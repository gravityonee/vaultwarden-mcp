package vaultwarden

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gravityonee/vaultwarden-mcp/internal/config"
	"github.com/gravityonee/vaultwarden-mcp/internal/crypto"
	"golang.org/x/crypto/hkdf"
)

// Client manages authenticated, encrypted communication with a Vaultwarden server.
type Client struct {
	cfg        *config.Config
	httpClient *http.Client
	deviceID   string

	mu           sync.RWMutex
	syncMu       sync.Mutex
	authMu       sync.Mutex
	accessToken  string
	tokenExpiry  time.Time
	userSymKey   *crypto.SymmetricKey
	rsaPrivKey   *rsa.PrivateKey
	orgKeys      map[string]*crypto.SymmetricKey
	profile      apiProfile
	folders      []apiFolder
	collections  []apiCollection
	ciphers      []apiCipher
	sends        []apiSend
	lastSyncedAt time.Time
}

// NewClient constructs a Vaultwarden client without performing network calls yet.
func NewClient(cfg *config.Config) *Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: cfg.TLSInsecureSkipVerify, //nolint:gosec // explicit opt-in via config
		},
	}
	devID := cfg.DeviceID
	if devID == "" {
		devID = newUUIDv4()
	}
	return &Client{
		cfg: cfg,
		httpClient: &http.Client{
			Timeout:   cfg.RequestTimeout,
			Transport: tr,
		},
		deviceID: devID,
		orgKeys:  make(map[string]*crypto.SymmetricKey),
	}
}

// Close zeros sensitive key material in memory.
func (c *Client) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.userSymKey.Zero()
	c.userSymKey = nil
	for _, k := range c.orgKeys {
		k.Zero()
	}
	c.orgKeys = nil
	c.accessToken = ""
}

// Sync authenticates if needed, fetches /api/sync, and derives/decrypts user and organization keys.
func (c *Client) Sync(ctx context.Context) error {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()

	if err := c.ensureAuthenticated(ctx); err != nil {
		return err
	}

	var syncResp apiSyncResponse
	if err := c.doJSON(ctx, http.MethodGet, "/api/sync", nil, &syncResp); err != nil {
		return fmt.Errorf("sync vault: %w", err)
	}

	if err := c.unlockKeys(ctx, syncResp.Profile); err != nil {
		return fmt.Errorf("unlock keys: %w", err)
	}

	c.mu.Lock()
	c.profile = syncResp.Profile
	c.folders = syncResp.Folders
	c.collections = syncResp.Collections
	c.ciphers = syncResp.Ciphers
	c.sends = syncResp.Sends
	c.lastSyncedAt = time.Now().UTC()
	c.mu.Unlock()

	return nil
}

// Status returns non-sensitive vault metadata.
func (c *Client) Status(ctx context.Context) (*VaultStatus, error) {
	if err := c.ensureSynced(ctx); err != nil {
		return nil, err
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	var lastSync string
	if !c.lastSyncedAt.IsZero() {
		lastSync = c.lastSyncedAt.Format(time.RFC3339)
	}
	return &VaultStatus{
		BaseURL:           c.cfg.BaseURL,
		UserEmail:         c.profile.Email,
		UserID:            c.profile.ID,
		CipherCount:       len(c.ciphers),
		FolderCount:       len(c.folders),
		OrganizationCount: len(c.profile.Organizations),
		CollectionCount:   len(c.collections),
		SendCount:         len(c.sends),
		LastSyncedAt:      lastSync,
	}, nil
}

// ListCiphers returns decrypted non-secret cipher summaries matching the provided filters.
func (c *Client) ListCiphers(ctx context.Context, query, folderID, orgID, collectionID string, cipherType int, favoritesOnly, includeDeleted bool) ([]CipherSummary, error) {
	if err := c.ensureSynced(ctx); err != nil {
		return nil, err
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	q := strings.ToLower(strings.TrimSpace(query))
	var out []CipherSummary
	for _, raw := range c.ciphers {
		if !includeDeleted && raw.DeletedDate != nil && *raw.DeletedDate != "" {
			continue
		}
		if favoritesOnly && !raw.Favorite {
			continue
		}
		if cipherType > 0 && raw.Type != cipherType {
			continue
		}
		if folderID != "" && strVal(raw.FolderID) != folderID {
			continue
		}
		if orgID != "" && strVal(raw.OrganizationID) != orgID {
			continue
		}
		if collectionID != "" && !containsStr(raw.CollectionIDs, collectionID) {
			continue
		}

		dec, err := c.decryptCipherLocked(raw)
		if err != nil {
			continue
		}

		var username string
		var uris []string
		var hasTOTP bool
		if dec.Login != nil {
			username = dec.Login.Username
			hasTOTP = dec.Login.TOTP != ""
			for _, u := range dec.Login.URIs {
				uris = append(uris, u.URI)
			}
		}

		if q != "" && !matchesCipherQuery(dec, username, uris, q) {
			continue
		}

		out = append(out, CipherSummary{
			ID:             dec.ID,
			OrganizationID: dec.OrganizationID,
			FolderID:       dec.FolderID,
			CollectionIDs:  dec.CollectionIDs,
			Type:           dec.Type,
			TypeName:       dec.TypeName,
			Name:           dec.Name,
			Username:       username,
			URIs:           uris,
			Favorite:       dec.Favorite,
			HasTOTP:        hasTOTP,
			DeletedDate:    dec.DeletedDate,
			RevisionDate:   dec.RevisionDate,
		})
	}
	return out, nil
}

// GetCipher returns a fully decrypted cipher by ID.
func (c *Client) GetCipher(ctx context.Context, id string) (*DecryptedCipher, error) {
	if err := validateResourceID(id); err != nil {
		return nil, err
	}
	if err := c.ensureSynced(ctx); err != nil {
		return nil, err
	}
	var raw apiCipher
	if err := c.doJSON(ctx, http.MethodGet, "/api/ciphers/"+url.PathEscape(id), nil, &raw); err != nil {
		return nil, fmt.Errorf("get cipher: %w", err)
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.decryptCipherLocked(raw)
}

// CreateCipher encrypts and creates a new cipher in Vaultwarden.
func (c *Client) CreateCipher(ctx context.Context, input DecryptedCipher) (*DecryptedCipher, error) {
	if err := c.ensureSynced(ctx); err != nil {
		return nil, err
	}

	c.mu.RLock()
	encCipher, err := c.encryptCipherLocked(input)
	c.mu.RUnlock()
	if err != nil {
		return nil, err
	}

	var resp apiCipher
	if len(input.CollectionIDs) > 0 && input.OrganizationID != "" {
		payload := struct {
			Cipher        apiCipher `json:"cipher"`
			CollectionIDs []string  `json:"collectionIds"`
		}{
			Cipher:        encCipher,
			CollectionIDs: input.CollectionIDs,
		}
		if err := c.doJSON(ctx, http.MethodPost, "/api/ciphers/create", payload, &resp); err != nil {
			return nil, fmt.Errorf("create org cipher: %w", err)
		}
	} else {
		if err := c.doJSON(ctx, http.MethodPost, "/api/ciphers", encCipher, &resp); err != nil {
			return nil, fmt.Errorf("create cipher: %w", err)
		}
	}

	_ = c.Sync(ctx)
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.decryptCipherLocked(resp)
}

// UpdateCipher encrypts and updates an existing cipher by ID.
func (c *Client) UpdateCipher(ctx context.Context, id string, input DecryptedCipher) (*DecryptedCipher, error) {
	if err := validateResourceID(id); err != nil {
		return nil, err
	}
	if err := c.ensureSynced(ctx); err != nil {
		return nil, err
	}

	c.mu.RLock()
	encCipher, err := c.encryptCipherLocked(input)
	c.mu.RUnlock()
	if err != nil {
		return nil, err
	}

	var resp apiCipher
	if err := c.doJSON(ctx, http.MethodPut, "/api/ciphers/"+url.PathEscape(id), encCipher, &resp); err != nil {
		return nil, fmt.Errorf("update cipher: %w", err)
	}

	_ = c.Sync(ctx)
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.decryptCipherLocked(resp)
}

// DeleteCipher soft-deletes (trash) or permanently deletes a cipher.
func (c *Client) DeleteCipher(ctx context.Context, id string, permanent bool) error {
	if err := validateResourceID(id); err != nil {
		return err
	}
	if err := c.ensureAuthenticated(ctx); err != nil {
		return err
	}
	if permanent {
		if err := c.doJSON(ctx, http.MethodDelete, "/api/ciphers/"+url.PathEscape(id), nil, nil); err != nil {
			return fmt.Errorf("permanent delete cipher: %w", err)
		}
	} else {
		if err := c.doJSON(ctx, http.MethodPut, "/api/ciphers/"+url.PathEscape(id)+"/delete", nil, nil); err != nil {
			return fmt.Errorf("soft delete cipher: %w", err)
		}
	}
	return c.Sync(ctx)
}

// RestoreCipher restores a soft-deleted cipher from trash.
func (c *Client) RestoreCipher(ctx context.Context, id string) error {
	if err := validateResourceID(id); err != nil {
		return err
	}
	if err := c.ensureAuthenticated(ctx); err != nil {
		return err
	}
	if err := c.doJSON(ctx, http.MethodPut, "/api/ciphers/"+url.PathEscape(id)+"/restore", nil, nil); err != nil {
		return fmt.Errorf("restore cipher: %w", err)
	}
	return c.Sync(ctx)
}

// UpdateCipherCollections updates the collection assignments of an organization cipher.
func (c *Client) UpdateCipherCollections(ctx context.Context, id string, collectionIDs []string) error {
	if err := validateResourceID(id); err != nil {
		return err
	}
	if err := c.ensureAuthenticated(ctx); err != nil {
		return err
	}
	payload := map[string][]string{"collectionIds": collectionIDs}
	if err := c.doJSON(ctx, http.MethodPut, "/api/ciphers/"+url.PathEscape(id)+"/collections", payload, nil); err != nil {
		return fmt.Errorf("update cipher collections: %w", err)
	}
	return c.Sync(ctx)
}

// ShareCipher moves a personal cipher into an organization and assigns it to collections.
func (c *Client) ShareCipher(ctx context.Context, id, organizationID string, collectionIDs []string) (*DecryptedCipher, error) {
	if err := validateResourceID(id); err != nil {
		return nil, err
	}
	if err := c.ensureSynced(ctx); err != nil {
		return nil, err
	}
	dec, err := c.GetCipher(ctx, id)
	if err != nil {
		return nil, err
	}
	dec.OrganizationID = organizationID
	dec.CollectionIDs = collectionIDs

	c.mu.RLock()
	encCipher, err := c.encryptCipherLocked(*dec)
	c.mu.RUnlock()
	if err != nil {
		return nil, err
	}
	encCipher.ID = id

	payload := struct {
		Cipher        apiCipher `json:"cipher"`
		CollectionIDs []string  `json:"collectionIds"`
	}{
		Cipher:        encCipher,
		CollectionIDs: collectionIDs,
	}
	var resp apiCipher
	if err := c.doJSON(ctx, http.MethodPost, "/api/ciphers/"+url.PathEscape(id)+"/share", payload, &resp); err != nil {
		return nil, fmt.Errorf("share cipher: %w", err)
	}
	_ = c.Sync(ctx)
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.decryptCipherLocked(resp)
}

// ListFolders returns all decrypted folders.
func (c *Client) ListFolders(ctx context.Context) ([]DecryptedFolder, error) {
	if err := c.ensureSynced(ctx); err != nil {
		return nil, err
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	out := make([]DecryptedFolder, 0, len(c.folders))
	for _, f := range c.folders {
		name, err := crypto.DecryptString(f.Name, c.userSymKey)
		if err != nil {
			name = "[decryption failed]"
		}
		out = append(out, DecryptedFolder{ID: f.ID, Name: name})
	}
	return out, nil
}

// CreateFolder creates a new encrypted folder.
func (c *Client) CreateFolder(ctx context.Context, name string) (*DecryptedFolder, error) {
	if err := c.ensureSynced(ctx); err != nil {
		return nil, err
	}
	c.mu.RLock()
	encName, err := crypto.EncryptString(name, c.userSymKey)
	c.mu.RUnlock()
	if err != nil {
		return nil, err
	}

	var resp apiFolder
	if err := c.doJSON(ctx, http.MethodPost, "/api/folders", map[string]string{"name": encName}, &resp); err != nil {
		return nil, fmt.Errorf("create folder: %w", err)
	}
	_ = c.Sync(ctx)
	return &DecryptedFolder{ID: resp.ID, Name: name}, nil
}

// UpdateFolder renames an existing folder.
func (c *Client) UpdateFolder(ctx context.Context, id, name string) (*DecryptedFolder, error) {
	if err := validateResourceID(id); err != nil {
		return nil, err
	}
	if err := c.ensureSynced(ctx); err != nil {
		return nil, err
	}
	c.mu.RLock()
	encName, err := crypto.EncryptString(name, c.userSymKey)
	c.mu.RUnlock()
	if err != nil {
		return nil, err
	}

	var resp apiFolder
	if err := c.doJSON(ctx, http.MethodPut, "/api/folders/"+url.PathEscape(id), map[string]string{"name": encName}, &resp); err != nil {
		return nil, fmt.Errorf("update folder: %w", err)
	}
	_ = c.Sync(ctx)
	return &DecryptedFolder{ID: resp.ID, Name: name}, nil
}

// DeleteFolder deletes a folder by ID (ciphers inside become unfoldered).
func (c *Client) DeleteFolder(ctx context.Context, id string) error {
	if err := validateResourceID(id); err != nil {
		return err
	}
	if err := c.ensureAuthenticated(ctx); err != nil {
		return err
	}
	if err := c.doJSON(ctx, http.MethodDelete, "/api/folders/"+url.PathEscape(id), nil, nil); err != nil {
		return fmt.Errorf("delete folder: %w", err)
	}
	return c.Sync(ctx)
}

// ListOrganizations returns organizations the user belongs to.
func (c *Client) ListOrganizations(ctx context.Context) ([]OrganizationInfo, error) {
	if err := c.ensureSynced(ctx); err != nil {
		return nil, err
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	out := make([]OrganizationInfo, 0, len(c.profile.Organizations))
	for _, o := range c.profile.Organizations {
		out = append(out, OrganizationInfo{
			ID:      o.ID,
			Name:    o.Name,
			Enabled: o.Enabled,
			Type:    o.Type,
			Status:  o.Status,
		})
	}
	return out, nil
}

// ListCollections returns decrypted collections, optionally filtered by organizationID.
func (c *Client) ListCollections(ctx context.Context, organizationID string) ([]DecryptedCollection, error) {
	if err := c.ensureSynced(ctx); err != nil {
		return nil, err
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	var out []DecryptedCollection
	for _, col := range c.collections {
		if organizationID != "" && col.OrganizationID != organizationID {
			continue
		}
		key := c.orgKeys[col.OrganizationID]
		name := "[key unavailable]"
		if key != nil {
			if dec, err := crypto.DecryptString(col.Name, key); err == nil {
				name = dec
			}
		}
		out = append(out, DecryptedCollection{
			ID:             col.ID,
			OrganizationID: col.OrganizationID,
			Name:           name,
			ReadOnly:       col.ReadOnly,
			HidePasswords:  col.HidePasswords,
		})
	}
	return out, nil
}

// ListSends returns all decrypted Sends.
func (c *Client) ListSends(ctx context.Context) ([]DecryptedSend, error) {
	if err := c.ensureSynced(ctx); err != nil {
		return nil, err
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	out := make([]DecryptedSend, 0, len(c.sends))
	for _, s := range c.sends {
		ds := DecryptedSend{
			ID:             s.ID,
			Type:           s.Type,
			MaxAccessCount: s.MaxAccessCount,
			AccessCount:    s.AccessCount,
			Disabled:       s.Disabled,
			DeletionDate:   s.DeletionDate,
		}
		if s.ExpirationDate != nil {
			ds.ExpirationDate = *s.ExpirationDate
		}
		if sendKey, err := c.decryptSendKeyLocked(s.Key); err == nil {
			if name, err := crypto.DecryptString(s.Name, sendKey); err == nil {
				ds.Name = name
			}
			if s.Notes != nil {
				if notes, err := crypto.DecryptString(*s.Notes, sendKey); err == nil {
					ds.Notes = notes
				}
			}
			if s.Text != nil && s.Text.Text != nil {
				if txt, err := crypto.DecryptString(*s.Text.Text, sendKey); err == nil {
					ds.Text = txt
				}
			}
			sendKey.Zero()
		}
		out = append(out, ds)
	}
	return out, nil
}

// CreateTextSend creates a new encrypted text Send with an optional deletion delay (default 7 days).
func (c *Client) CreateTextSend(ctx context.Context, name, text, notes string, maxAccess int, deleteAfterHours int) (*DecryptedSend, error) {
	if err := c.ensureSynced(ctx); err != nil {
		return nil, err
	}
	if deleteAfterHours <= 0 {
		deleteAfterHours = 24 * 7
	}

	rawSendKey := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, rawSendKey); err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(rawSendKey)

	sendSymKey, err := stretchSendKey(rawSendKey)
	if err != nil {
		return nil, err
	}
	defer sendSymKey.Zero()

	c.mu.RLock()
	encKey, err := crypto.EncryptBytes(rawSendKey, c.userSymKey)
	c.mu.RUnlock()
	if err != nil {
		return nil, err
	}

	encName, err := crypto.EncryptString(name, sendSymKey)
	if err != nil {
		return nil, err
	}
	encText, err := crypto.EncryptString(text, sendSymKey)
	if err != nil {
		return nil, err
	}
	var encNotesPtr *string
	if notes != "" {
		encNotes, err := crypto.EncryptString(notes, sendSymKey)
		if err != nil {
			return nil, err
		}
		encNotesPtr = &encNotes
	}

	var maxAccPtr *int
	if maxAccess > 0 {
		maxAccPtr = &maxAccess
	}

	payload := apiSend{
		Type:           0,
		Key:            encKey,
		Name:           encName,
		Notes:          encNotesPtr,
		Text:           &apiSendText{Text: &encText, Hidden: false},
		MaxAccessCount: maxAccPtr,
		DeletionDate:   time.Now().UTC().Add(time.Duration(deleteAfterHours) * time.Hour).Format(time.RFC3339),
	}

	var resp apiSend
	if err := c.doJSON(ctx, http.MethodPost, "/api/sends", payload, &resp); err != nil {
		return nil, fmt.Errorf("create send: %w", err)
	}
	_ = c.Sync(ctx)

	return &DecryptedSend{
		ID:             resp.ID,
		Type:           resp.Type,
		Name:           name,
		Text:           text,
		Notes:          notes,
		MaxAccessCount: resp.MaxAccessCount,
		AccessCount:    resp.AccessCount,
		Disabled:       resp.Disabled,
		DeletionDate:   resp.DeletionDate,
	}, nil
}

// DeleteSend deletes a Send by ID.
func (c *Client) DeleteSend(ctx context.Context, id string) error {
	if err := validateResourceID(id); err != nil {
		return err
	}
	if err := c.ensureAuthenticated(ctx); err != nil {
		return err
	}
	if err := c.doJSON(ctx, http.MethodDelete, "/api/sends/"+url.PathEscape(id), nil, nil); err != nil {
		return fmt.Errorf("delete send: %w", err)
	}
	return c.Sync(ctx)
}

func (c *Client) ensureSynced(ctx context.Context) error {
	c.mu.RLock()
	synced := !c.lastSyncedAt.IsZero() && c.userSymKey != nil
	c.mu.RUnlock()
	if synced {
		return nil
	}
	return c.Sync(ctx)
}

func (c *Client) ensureAuthenticated(ctx context.Context) error {
	c.mu.RLock()
	valid := c.accessToken != "" && time.Now().Add(30*time.Second).Before(c.tokenExpiry)
	c.mu.RUnlock()
	if valid {
		return nil
	}

	c.authMu.Lock()
	defer c.authMu.Unlock()

	c.mu.RLock()
	valid = c.accessToken != "" && time.Now().Add(30*time.Second).Before(c.tokenExpiry)
	c.mu.RUnlock()
	if valid {
		return nil
	}
	return c.authenticate(ctx)
}

func (c *Client) authenticate(ctx context.Context) error {
	form := url.Values{}
	if c.cfg.ClientID != "" && c.cfg.ClientSecret != "" {
		form.Set("grant_type", "client_credentials")
		form.Set("scope", "api")
		form.Set("client_id", c.cfg.ClientID)
		form.Set("client_secret", c.cfg.ClientSecret)
		form.Set("deviceType", "21") // SDK / Server
		form.Set("deviceIdentifier", c.deviceID)
		form.Set("deviceName", "vaultwarden-mcp")
	} else {
		pre, err := c.prelogin(ctx, c.cfg.Email)
		if err != nil {
			return err
		}
		masterKey, err := crypto.DeriveMasterKey(c.cfg.Password, c.cfg.Email, pre.Kdf, pre.KdfIterations, pre.KdfMemory, pre.KdfParallelism)
		if err != nil {
			return err
		}
		defer crypto.ZeroBytes(masterKey)

		form.Set("grant_type", "password")
		form.Set("username", c.cfg.Email)
		form.Set("password", crypto.HashMasterPassword(masterKey, c.cfg.Password))
		form.Set("scope", "api offline_access")
		form.Set("client_id", "connector")
		form.Set("deviceType", "21")
		form.Set("deviceIdentifier", c.deviceID)
		form.Set("deviceName", "vaultwarden-mcp")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.BaseURL+"/identity/connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if msg := extractAPIError(body); msg != "" {
			return fmt.Errorf("authentication failed (HTTP %d): %s", resp.StatusCode, msg)
		}
		return fmt.Errorf("authentication failed (HTTP %d)", resp.StatusCode)
	}

	var tok struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return fmt.Errorf("decode token response: %w", err)
	}
	if tok.AccessToken == "" {
		return errors.New("empty access_token from vaultwarden")
	}

	ttl := time.Duration(tok.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 55 * time.Minute
	}

	c.mu.Lock()
	c.accessToken = tok.AccessToken
	c.tokenExpiry = time.Now().Add(ttl)
	c.mu.Unlock()
	return nil
}

type preloginResponse struct {
	Kdf            int `json:"kdf"`
	KdfIterations  int `json:"kdfIterations"`
	KdfMemory      int `json:"kdfMemory"`
	KdfParallelism int `json:"kdfParallelism"`
}

func (c *Client) prelogin(ctx context.Context, email string) (*preloginResponse, error) {
	var out preloginResponse
	payload := map[string]string{"email": email}
	if err := c.doJSONPublic(ctx, http.MethodPost, "/identity/accounts/prelogin", payload, &out); err != nil {
		// Older/some deployments expose /api/accounts/prelogin.
		if err2 := c.doJSONPublic(ctx, http.MethodPost, "/api/accounts/prelogin", payload, &out); err2 != nil {
			return nil, fmt.Errorf("prelogin: %w", err)
		}
	}
	return &out, nil
}

func (c *Client) unlockKeys(ctx context.Context, profile apiProfile) error {
	email := profile.Email
	if email == "" {
		email = c.cfg.Email
	}
	pre, err := c.prelogin(ctx, email)
	if err != nil {
		return err
	}

	masterKey, err := crypto.DeriveMasterKey(c.cfg.MasterPassword, email, pre.Kdf, pre.KdfIterations, pre.KdfMemory, pre.KdfParallelism)
	if err != nil {
		return err
	}
	defer crypto.ZeroBytes(masterKey)

	stretched, err := crypto.StretchKey(masterKey)
	if err != nil {
		return err
	}
	defer stretched.Zero()

	rawSymKey, err := crypto.DecryptBytes(profile.Key, stretched)
	if err != nil {
		return fmt.Errorf("decrypt profile symmetric key (check master password): %w", err)
	}
	defer crypto.ZeroBytes(rawSymKey)

	userSymKey, err := crypto.SplitSymmetricKey(rawSymKey)
	if err != nil {
		return err
	}

	var rsaPriv *rsa.PrivateKey
	if profile.PrivateKey != "" {
		privDER, err := crypto.DecryptBytes(profile.PrivateKey, userSymKey)
		if err != nil {
			userSymKey.Zero()
			return fmt.Errorf("decrypt rsa private key: %w", err)
		}
		defer crypto.ZeroBytes(privDER)
		rsaPriv, err = crypto.ParsePKCS8PrivateKey(privDER)
		if err != nil {
			userSymKey.Zero()
			return err
		}
	}

	orgKeys := make(map[string]*crypto.SymmetricKey)
	for _, org := range profile.Organizations {
		if org.Key == "" || rsaPriv == nil {
			continue
		}
		rawOrgKey, err := crypto.DecryptRSA(org.Key, rsaPriv)
		if err != nil {
			continue
		}
		orgSym, err := crypto.SplitSymmetricKey(rawOrgKey)
		crypto.ZeroBytes(rawOrgKey)
		if err == nil {
			orgKeys[org.ID] = orgSym
		}
	}

	c.mu.Lock()
	c.userSymKey.Zero()
	for _, k := range c.orgKeys {
		k.Zero()
	}
	c.userSymKey = userSymKey
	c.rsaPrivKey = rsaPriv
	c.orgKeys = orgKeys
	c.mu.Unlock()
	return nil
}

func (c *Client) keyForCipherLocked(orgID *string, cipherKeyEnc *string) (*crypto.SymmetricKey, func()) {
	baseKey := c.userSymKey
	if orgID != nil && *orgID != "" {
		if ok := c.orgKeys[*orgID]; ok != nil {
			baseKey = ok
		}
	}
	if cipherKeyEnc != nil && *cipherKeyEnc != "" && baseKey != nil {
		if raw, err := crypto.DecryptBytes(*cipherKeyEnc, baseKey); err == nil {
			if ck, err := crypto.SplitSymmetricKey(raw); err == nil {
				crypto.ZeroBytes(raw)
				return ck, ck.Zero
			}
			crypto.ZeroBytes(raw)
		}
	}
	return baseKey, func() {}
}

func (c *Client) decryptCipherLocked(raw apiCipher) (*DecryptedCipher, error) {
	key, cleanup := c.keyForCipherLocked(raw.OrganizationID, raw.Key)
	defer cleanup()
	if key == nil {
		return nil, errors.New("decryption key unavailable")
	}

	dec := &DecryptedCipher{
		ID:             raw.ID,
		OrganizationID: strVal(raw.OrganizationID),
		FolderID:       strVal(raw.FolderID),
		CollectionIDs:  raw.CollectionIDs,
		Type:           raw.Type,
		TypeName:       cipherTypeName(raw.Type),
		Favorite:       raw.Favorite,
		CreationDate:   raw.CreationDate,
		RevisionDate:   raw.RevisionDate,
		DeletedDate:    strVal(raw.DeletedDate),
	}

	var err error
	if dec.Name, err = crypto.DecryptString(raw.Name, key); err != nil {
		return nil, fmt.Errorf("decrypt cipher name: %w", err)
	}
	dec.Notes = decryptOpt(raw.Notes, key)

	if raw.Login != nil {
		l := &LoginData{
			Username: decryptOpt(raw.Login.Username, key),
			Password: decryptOpt(raw.Login.Password, key),
			TOTP:     decryptOpt(raw.Login.Totp, key),
		}
		for _, u := range raw.Login.Uris {
			uriVal, _ := crypto.DecryptString(u.Uri, key)
			l.URIs = append(l.URIs, URIData{URI: uriVal, Match: u.Match})
		}
		dec.Login = l
	}
	if raw.SecureNote != nil {
		dec.SecureNote = &SecureNoteData{Type: raw.SecureNote.Type}
	}
	if raw.Card != nil {
		dec.Card = &CardData{
			CardholderName: decryptOpt(raw.Card.CardholderName, key),
			Brand:          decryptOpt(raw.Card.Brand, key),
			Number:         decryptOpt(raw.Card.Number, key),
			ExpMonth:       decryptOpt(raw.Card.ExpMonth, key),
			ExpYear:        decryptOpt(raw.Card.ExpYear, key),
			Code:           decryptOpt(raw.Card.Code, key),
		}
	}
	if raw.Identity != nil {
		dec.Identity = &IdentityData{
			Title:          decryptOpt(raw.Identity.Title, key),
			FirstName:      decryptOpt(raw.Identity.FirstName, key),
			MiddleName:     decryptOpt(raw.Identity.MiddleName, key),
			LastName:       decryptOpt(raw.Identity.LastName, key),
			Username:       decryptOpt(raw.Identity.Username, key),
			Company:        decryptOpt(raw.Identity.Company, key),
			SSN:            decryptOpt(raw.Identity.SSN, key),
			PassportNumber: decryptOpt(raw.Identity.PassportNumber, key),
			LicenseNumber:  decryptOpt(raw.Identity.LicenseNumber, key),
			Email:          decryptOpt(raw.Identity.Email, key),
			Phone:          decryptOpt(raw.Identity.Phone, key),
			Address1:       decryptOpt(raw.Identity.Address1, key),
			Address2:       decryptOpt(raw.Identity.Address2, key),
			Address3:       decryptOpt(raw.Identity.Address3, key),
			City:           decryptOpt(raw.Identity.City, key),
			State:          decryptOpt(raw.Identity.State, key),
			PostalCode:     decryptOpt(raw.Identity.PostalCode, key),
			Country:        decryptOpt(raw.Identity.Country, key),
		}
	}
	if raw.SSHKey != nil {
		dec.SSHKey = &SSHKeyData{
			PrivateKey:     decryptOpt(raw.SSHKey.PrivateKey, key),
			PublicKey:      decryptOpt(raw.SSHKey.PublicKey, key),
			KeyFingerprint: decryptOpt(raw.SSHKey.KeyFingerprint, key),
		}
	}
	for _, f := range raw.Fields {
		dec.Fields = append(dec.Fields, FieldData{
			Name:  decryptOpt(f.Name, key),
			Value: decryptOpt(f.Value, key),
			Type:  f.Type,
		})
	}
	for _, ph := range raw.PasswordHistory {
		if pw, err := crypto.DecryptString(ph.Password, key); err == nil {
			dec.PasswordHistory = append(dec.PasswordHistory, PasswordHistoryEntry{
				LastUsedDate: ph.LastUsedDate,
				Password:     pw,
			})
		}
	}
	return dec, nil
}

func (c *Client) encryptCipherLocked(in DecryptedCipher) (apiCipher, error) {
	key := c.userSymKey
	var orgIDPtr *string
	if in.OrganizationID != "" {
		orgKey := c.orgKeys[in.OrganizationID]
		if orgKey == nil {
			return apiCipher{}, fmt.Errorf("organization key not available for %s", in.OrganizationID)
		}
		key = orgKey
		orgIDPtr = &in.OrganizationID
	}
	if key == nil {
		return apiCipher{}, errors.New("encryption key unavailable")
	}

	encName, err := crypto.EncryptString(in.Name, key)
	if err != nil {
		return apiCipher{}, err
	}

	encNotes, err := encryptOptErr(in.Notes, key)
	if err != nil {
		return apiCipher{}, err
	}

	out := apiCipher{
		OrganizationID: orgIDPtr,
		FolderID:       optStr(in.FolderID),
		CollectionIDs:  in.CollectionIDs,
		Type:           in.Type,
		Name:           encName,
		Notes:          encNotes,
		Favorite:       in.Favorite,
	}

	if in.Login != nil {
		u, err := encryptOptErr(in.Login.Username, key)
		if err != nil {
			return apiCipher{}, err
		}
		p, err := encryptOptErr(in.Login.Password, key)
		if err != nil {
			return apiCipher{}, err
		}
		t, err := encryptOptErr(in.Login.TOTP, key)
		if err != nil {
			return apiCipher{}, err
		}
		l := &apiLogin{Username: u, Password: p, Totp: t}
		for _, uri := range in.Login.URIs {
			encU, err := crypto.EncryptString(uri.URI, key)
			if err != nil {
				return apiCipher{}, err
			}
			l.Uris = append(l.Uris, apiURI{Uri: encU, Match: uri.Match})
		}
		out.Login = l
	}
	if in.SecureNote != nil {
		out.SecureNote = &apiSecureNote{Type: in.SecureNote.Type}
	} else if in.Type == CipherTypeSecureNote {
		out.SecureNote = &apiSecureNote{Type: 0}
	}
	if in.Card != nil {
		ch, err := encryptOptErr(in.Card.CardholderName, key)
		if err != nil {
			return apiCipher{}, err
		}
		br, err := encryptOptErr(in.Card.Brand, key)
		if err != nil {
			return apiCipher{}, err
		}
		num, err := encryptOptErr(in.Card.Number, key)
		if err != nil {
			return apiCipher{}, err
		}
		em, err := encryptOptErr(in.Card.ExpMonth, key)
		if err != nil {
			return apiCipher{}, err
		}
		ey, err := encryptOptErr(in.Card.ExpYear, key)
		if err != nil {
			return apiCipher{}, err
		}
		code, err := encryptOptErr(in.Card.Code, key)
		if err != nil {
			return apiCipher{}, err
		}
		out.Card = &apiCard{
			CardholderName: ch,
			Brand:          br,
			Number:         num,
			ExpMonth:       em,
			ExpYear:        ey,
			Code:           code,
		}
	}
	if in.Identity != nil {
		out.Identity = &apiIdentity{
			Title:          encryptOpt(in.Identity.Title, key),
			FirstName:      encryptOpt(in.Identity.FirstName, key),
			MiddleName:     encryptOpt(in.Identity.MiddleName, key),
			LastName:       encryptOpt(in.Identity.LastName, key),
			Username:       encryptOpt(in.Identity.Username, key),
			Company:        encryptOpt(in.Identity.Company, key),
			SSN:            encryptOpt(in.Identity.SSN, key),
			PassportNumber: encryptOpt(in.Identity.PassportNumber, key),
			LicenseNumber:  encryptOpt(in.Identity.LicenseNumber, key),
			Email:          encryptOpt(in.Identity.Email, key),
			Phone:          encryptOpt(in.Identity.Phone, key),
			Address1:       encryptOpt(in.Identity.Address1, key),
			Address2:       encryptOpt(in.Identity.Address2, key),
			Address3:       encryptOpt(in.Identity.Address3, key),
			City:           encryptOpt(in.Identity.City, key),
			State:          encryptOpt(in.Identity.State, key),
			PostalCode:     encryptOpt(in.Identity.PostalCode, key),
			Country:        encryptOpt(in.Identity.Country, key),
		}
	}
	if in.SSHKey != nil {
		pk, err := encryptOptErr(in.SSHKey.PrivateKey, key)
		if err != nil {
			return apiCipher{}, err
		}
		pub, err := encryptOptErr(in.SSHKey.PublicKey, key)
		if err != nil {
			return apiCipher{}, err
		}
		fp, err := encryptOptErr(in.SSHKey.KeyFingerprint, key)
		if err != nil {
			return apiCipher{}, err
		}
		out.SSHKey = &apiSSHKey{
			PrivateKey:     pk,
			PublicKey:      pub,
			KeyFingerprint: fp,
		}
	}
	for _, f := range in.Fields {
		fn, err := encryptOptErr(f.Name, key)
		if err != nil {
			return apiCipher{}, err
		}
		fv, err := encryptOptErr(f.Value, key)
		if err != nil {
			return apiCipher{}, err
		}
		out.Fields = append(out.Fields, apiField{
			Name:  fn,
			Value: fv,
			Type:  f.Type,
		})
	}
	return out, nil
}

func (c *Client) decryptSendKeyLocked(encSendKey string) (*crypto.SymmetricKey, error) {
	raw, err := crypto.DecryptBytes(encSendKey, c.userSymKey)
	if err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(raw)
	return stretchSendKey(raw)
}

func stretchSendKey(raw []byte) (*crypto.SymmetricKey, error) {
	r := hkdf.New(sha256.New, raw, []byte("bitwarden-send"), []byte("send"))
	stretched := make([]byte, 64)
	if _, err := io.ReadFull(r, stretched); err != nil {
		return nil, err
	}
	defer crypto.ZeroBytes(stretched)
	return crypto.SplitSymmetricKey(stretched)
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody, out any) error {
	err := c.doJSONInternal(ctx, method, path, reqBody, out, true)
	if err == nil {
		return nil
	}
	var httpErr *apiHTTPError
	if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusUnauthorized {
		c.mu.Lock()
		c.accessToken = ""
		c.tokenExpiry = time.Time{}
		c.mu.Unlock()
		if authErr := c.ensureAuthenticated(ctx); authErr != nil {
			return authErr
		}
		return c.doJSONInternal(ctx, method, path, reqBody, out, true)
	}
	return err
}

func (c *Client) doJSONPublic(ctx context.Context, method, path string, reqBody, out any) error {
	return c.doJSONInternal(ctx, method, path, reqBody, out, false)
}

type apiHTTPError struct {
	Method     string
	Path       string
	StatusCode int
	Message    string
}

func (e *apiHTTPError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("vaultwarden %s %s failed (HTTP %d): %s", e.Method, e.Path, e.StatusCode, e.Message)
	}
	return fmt.Sprintf("vaultwarden %s %s failed (HTTP %d)", e.Method, e.Path, e.StatusCode)
}

func (c *Client) doJSONInternal(ctx context.Context, method, path string, reqBody, out any, withAuth bool) error {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.cfg.BaseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if withAuth {
		c.mu.RLock()
		tok := c.accessToken
		c.mu.RUnlock()
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &apiHTTPError{
			Method:     method,
			Path:       path,
			StatusCode: resp.StatusCode,
			Message:    extractAPIError(respBytes),
		}
	}
	if out != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

func extractAPIError(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	var payload struct {
		ErrorDescription string `json:"error_description"`
		Message          string `json:"message"`
		ErrorModel       *struct {
			Message string `json:"message"`
		} `json:"ErrorModel"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return ""
	}
	if payload.ErrorModel != nil && payload.ErrorModel.Message != "" {
		return payload.ErrorModel.Message
	}
	if payload.Message != "" {
		return payload.Message
	}
	return payload.ErrorDescription
}

func matchesCipherQuery(dec *DecryptedCipher, username string, uris []string, q string) bool {
	if strings.Contains(strings.ToLower(dec.Name), q) ||
		strings.Contains(strings.ToLower(dec.Notes), q) ||
		strings.Contains(strings.ToLower(username), q) {
		return true
	}
	for _, u := range uris {
		if strings.Contains(strings.ToLower(u), q) {
			return true
		}
	}
	return false
}

func decryptOpt(s *string, key *crypto.SymmetricKey) string {
	if s == nil || *s == "" {
		return ""
	}
	out, err := crypto.DecryptString(*s, key)
	if err != nil {
		return ""
	}
	return out
}

func encryptOpt(s string, key *crypto.SymmetricKey) *string {
	if s == "" {
		return nil
	}
	enc, err := crypto.EncryptString(s, key)
	if err != nil {
		return nil
	}
	return &enc
}

func encryptOptErr(s string, key *crypto.SymmetricKey) (*string, error) {
	if s == "" {
		return nil, nil
	}
	enc, err := crypto.EncryptString(s, key)
	if err != nil {
		return nil, err
	}
	return &enc, nil
}

func optStr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func strVal(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func containsStr(slice []string, target string) bool {
	for _, item := range slice {
		if item == target {
			return true
		}
	}
	return false
}

func validateResourceID(id string) error {
	if id == "" || id == "." || id == ".." || strings.ContainsAny(id, "/\\?# \t\r\n") {
		return errors.New("invalid resource id")
	}
	return nil
}

func newUUIDv4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
