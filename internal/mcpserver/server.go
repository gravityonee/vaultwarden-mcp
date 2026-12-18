package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/gravityonee/vaultwarden-mcp/internal/crypto"
	"github.com/gravityonee/vaultwarden-mcp/internal/vaultwarden"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// VaultService defines the Vaultwarden operations exposed via MCP tools.
type VaultService interface {
	Sync(ctx context.Context) error
	Status(ctx context.Context) (*vaultwarden.VaultStatus, error)
	ListCiphers(ctx context.Context, query, folderID, orgID, collectionID string, cipherType int, favoritesOnly, includeDeleted bool) ([]vaultwarden.CipherSummary, error)
	GetCipher(ctx context.Context, id string) (*vaultwarden.DecryptedCipher, error)
	CreateCipher(ctx context.Context, input vaultwarden.DecryptedCipher) (*vaultwarden.DecryptedCipher, error)
	UpdateCipher(ctx context.Context, id string, input vaultwarden.DecryptedCipher) (*vaultwarden.DecryptedCipher, error)
	DeleteCipher(ctx context.Context, id string, permanent bool) error
	RestoreCipher(ctx context.Context, id string) error
	UpdateCipherCollections(ctx context.Context, id string, collectionIDs []string) error
	ShareCipher(ctx context.Context, id, organizationID string, collectionIDs []string) (*vaultwarden.DecryptedCipher, error)
	ListFolders(ctx context.Context) ([]vaultwarden.DecryptedFolder, error)
	CreateFolder(ctx context.Context, name string) (*vaultwarden.DecryptedFolder, error)
	UpdateFolder(ctx context.Context, id, name string) (*vaultwarden.DecryptedFolder, error)
	DeleteFolder(ctx context.Context, id string) error
	ListOrganizations(ctx context.Context) ([]vaultwarden.OrganizationInfo, error)
	ListCollections(ctx context.Context, organizationID string) ([]vaultwarden.DecryptedCollection, error)
	ListSends(ctx context.Context) ([]vaultwarden.DecryptedSend, error)
	CreateTextSend(ctx context.Context, name, text, notes string, maxAccess int, deleteAfterHours int) (*vaultwarden.DecryptedSend, error)
	DeleteSend(ctx context.Context, id string) error
}

type wrapper struct {
	svc              VaultService
	logger           *slog.Logger
	allowDestructive bool
}

// New creates a configured MCP server with full-access Vaultwarden tools.
func New(svc VaultService, logger *slog.Logger, allowDestructive bool, version string) *mcp.Server {
	if logger == nil {
		logger = slog.Default()
	}
	if version == "" {
		version = "1.0.0"
	}

	srv := mcp.NewServer(&mcp.Implementation{
		Name:    "vaultwarden-mcp",
		Version: version,
	}, nil)

	w := &wrapper{
		svc:              svc,
		logger:           logger,
		allowDestructive: allowDestructive,
	}
	w.registerTools(srv)
	return srv
}

func (w *wrapper) audit(tool string, start time.Time, err error) {
	attrs := []slog.Attr{
		slog.String("tool", tool),
		slog.Int64("duration_ms", time.Since(start).Milliseconds()),
	}
	if err != nil {
		attrs = append(attrs, slog.String("status", "error"), slog.String("error", err.Error()))
		w.logger.LogAttrs(context.Background(), slog.LevelWarn, "mcp_tool_call", attrs...)
		return
	}
	attrs = append(attrs, slog.String("status", "ok"))
	w.logger.LogAttrs(context.Background(), slog.LevelInfo, "mcp_tool_call", attrs...)
}

func (w *wrapper) requireDestructive(action string) error {
	if !w.allowDestructive {
		return fmt.Errorf("%s is disabled (VW_ALLOW_DESTRUCTIVE=false)", action)
	}
	return nil
}

func (w *wrapper) registerTools(srv *mcp.Server) {
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "vault_status",
		Description: "Get Vaultwarden connection, user, and item counts without returning secrets.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, *vaultwarden.VaultStatus, error) {
		start := time.Now()
		res, err := w.svc.Status(ctx)
		w.audit("vault_status", start, err)
		return nil, res, err
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "vault_sync",
		Description: "Force a full sync and key refresh from the Vaultwarden server.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, map[string]string, error) {
		start := time.Now()
		err := w.svc.Sync(ctx)
		w.audit("vault_sync", start, err)
		if err != nil {
			return nil, nil, err
		}
		return nil, map[string]string{"status": "synced"}, nil
	})

	type listCiphersIn struct {
		Query          string `json:"query,omitempty" jsonschema:"Case-insensitive search text across name, username, notes, and URIs"`
		FolderID       string `json:"folder_id,omitempty" jsonschema:"Filter by folder UUID"`
		OrganizationID string `json:"organization_id,omitempty" jsonschema:"Filter by organization UUID"`
		CollectionID   string `json:"collection_id,omitempty" jsonschema:"Filter by collection UUID"`
		Type           int    `json:"type,omitempty" jsonschema:"Cipher type: 1=login, 2=secure_note, 3=card, 4=identity, 5=ssh_key"`
		FavoritesOnly  bool   `json:"favorites_only,omitempty" jsonschema:"Only return favorite items"`
		IncludeDeleted bool   `json:"include_deleted,omitempty" jsonschema:"Include soft-deleted items in trash"`
	}
	type listCiphersOut struct {
		Count   int                         `json:"count"`
		Ciphers []vaultwarden.CipherSummary `json:"ciphers"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_ciphers",
		Description: "Search and list vault items (non-secret summaries: id, name, username, URIs, folder, org).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in listCiphersIn) (*mcp.CallToolResult, listCiphersOut, error) {
		start := time.Now()
		items, err := w.svc.ListCiphers(ctx, in.Query, in.FolderID, in.OrganizationID, in.CollectionID, in.Type, in.FavoritesOnly, in.IncludeDeleted)
		w.audit("list_ciphers", start, err)
		return nil, listCiphersOut{Count: len(items), Ciphers: items}, err
	})

	type idIn struct {
		ID string `json:"id" jsonschema:"Target item UUID"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "get_cipher",
		Description: "Retrieve and decrypt a full cipher by ID, including passwords, TOTP secrets, notes, cards, identities, SSH keys, and custom fields.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in idIn) (*mcp.CallToolResult, *vaultwarden.DecryptedCipher, error) {
		start := time.Now()
		if strings.TrimSpace(in.ID) == "" {
			err := errors.New("id is required")
			w.audit("get_cipher", start, err)
			return nil, nil, err
		}
		res, err := w.svc.GetCipher(ctx, in.ID)
		w.audit("get_cipher", start, err)
		return nil, res, err
	})

	type createCipherIn struct {
		Type           int                         `json:"type" jsonschema:"Cipher type (1=login, 2=secure_note, 3=card, 4=identity, 5=ssh_key)"`
		Name           string                      `json:"name" jsonschema:"Display name of the cipher"`
		Notes          string                      `json:"notes,omitempty" jsonschema:"Encrypted notes"`
		FolderID       string                      `json:"folder_id,omitempty" jsonschema:"Optional folder UUID"`
		OrganizationID string                      `json:"organization_id,omitempty" jsonschema:"Optional organization UUID"`
		CollectionIDs  []string                    `json:"collection_ids,omitempty" jsonschema:"Required when organization_id is set"`
		Favorite       bool                        `json:"favorite,omitempty"`
		Login          *vaultwarden.LoginData      `json:"login,omitempty"`
		Card           *vaultwarden.CardData       `json:"card,omitempty"`
		Identity       *vaultwarden.IdentityData   `json:"identity,omitempty"`
		SecureNote     *vaultwarden.SecureNoteData `json:"secure_note,omitempty"`
		SSHKey         *vaultwarden.SSHKeyData     `json:"ssh_key,omitempty"`
		Fields         []vaultwarden.FieldData     `json:"fields,omitempty"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "create_cipher",
		Description: "Encrypt and create a new vault cipher (login, secure note, card, identity, or SSH key).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in createCipherIn) (*mcp.CallToolResult, *vaultwarden.DecryptedCipher, error) {
		start := time.Now()
		if strings.TrimSpace(in.Name) == "" {
			err := errors.New("name is required")
			w.audit("create_cipher", start, err)
			return nil, nil, err
		}
		if in.Type < 1 || in.Type > 5 {
			err := errors.New("type must be between 1 and 5")
			w.audit("create_cipher", start, err)
			return nil, nil, err
		}
		res, err := w.svc.CreateCipher(ctx, vaultwarden.DecryptedCipher{
			Type:           in.Type,
			Name:           in.Name,
			Notes:          in.Notes,
			FolderID:       in.FolderID,
			OrganizationID: in.OrganizationID,
			CollectionIDs:  in.CollectionIDs,
			Favorite:       in.Favorite,
			Login:          in.Login,
			Card:           in.Card,
			Identity:       in.Identity,
			SecureNote:     in.SecureNote,
			SSHKey:         in.SSHKey,
			Fields:         in.Fields,
		})
		w.audit("create_cipher", start, err)
		return nil, res, err
	})

	type updateCipherIn struct {
		ID             string                      `json:"id" jsonschema:"Cipher UUID to update"`
		Type           int                         `json:"type" jsonschema:"Cipher type (1=login, 2=secure_note, 3=card, 4=identity, 5=ssh_key)"`
		Name           string                      `json:"name" jsonschema:"Display name of the cipher"`
		Notes          string                      `json:"notes,omitempty"`
		FolderID       string                      `json:"folder_id,omitempty"`
		OrganizationID string                      `json:"organization_id,omitempty"`
		CollectionIDs  []string                    `json:"collection_ids,omitempty"`
		Favorite       bool                        `json:"favorite,omitempty"`
		Login          *vaultwarden.LoginData      `json:"login,omitempty"`
		Card           *vaultwarden.CardData       `json:"card,omitempty"`
		Identity       *vaultwarden.IdentityData   `json:"identity,omitempty"`
		SecureNote     *vaultwarden.SecureNoteData `json:"secure_note,omitempty"`
		SSHKey         *vaultwarden.SSHKeyData     `json:"ssh_key,omitempty"`
		Fields         []vaultwarden.FieldData     `json:"fields,omitempty"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "update_cipher",
		Description: "Encrypt and replace an existing cipher by ID (fetch with get_cipher first to preserve existing fields).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in updateCipherIn) (*mcp.CallToolResult, *vaultwarden.DecryptedCipher, error) {
		start := time.Now()
		if strings.TrimSpace(in.ID) == "" || strings.TrimSpace(in.Name) == "" {
			err := errors.New("id and name are required")
			w.audit("update_cipher", start, err)
			return nil, nil, err
		}
		if in.Type < 1 || in.Type > 5 {
			err := errors.New("type must be between 1 and 5")
			w.audit("update_cipher", start, err)
			return nil, nil, err
		}
		res, err := w.svc.UpdateCipher(ctx, in.ID, vaultwarden.DecryptedCipher{
			ID:             in.ID,
			Type:           in.Type,
			Name:           in.Name,
			Notes:          in.Notes,
			FolderID:       in.FolderID,
			OrganizationID: in.OrganizationID,
			CollectionIDs:  in.CollectionIDs,
			Favorite:       in.Favorite,
			Login:          in.Login,
			Card:           in.Card,
			Identity:       in.Identity,
			SecureNote:     in.SecureNote,
			SSHKey:         in.SSHKey,
			Fields:         in.Fields,
		})
		w.audit("update_cipher", start, err)
		return nil, res, err
	})

	type deleteCipherIn struct {
		ID        string `json:"id" jsonschema:"Cipher UUID"`
		Permanent bool   `json:"permanent,omitempty" jsonschema:"If true, permanently deletes instead of moving to trash"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "delete_cipher",
		Description: "Soft-delete a cipher to trash, or permanently delete it when permanent=true.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in deleteCipherIn) (*mcp.CallToolResult, map[string]string, error) {
		start := time.Now()
		if err := w.requireDestructive("delete_cipher"); err != nil {
			w.audit("delete_cipher", start, err)
			return nil, nil, err
		}
		if strings.TrimSpace(in.ID) == "" {
			err := errors.New("id is required")
			w.audit("delete_cipher", start, err)
			return nil, nil, err
		}
		err := w.svc.DeleteCipher(ctx, in.ID, in.Permanent)
		w.audit("delete_cipher", start, err)
		if err != nil {
			return nil, nil, err
		}
		return nil, map[string]string{"status": "deleted", "id": in.ID}, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "restore_cipher",
		Description: "Restore a soft-deleted cipher from trash.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in idIn) (*mcp.CallToolResult, map[string]string, error) {
		start := time.Now()
		if strings.TrimSpace(in.ID) == "" {
			err := errors.New("id is required")
			w.audit("restore_cipher", start, err)
			return nil, nil, err
		}
		err := w.svc.RestoreCipher(ctx, in.ID)
		w.audit("restore_cipher", start, err)
		if err != nil {
			return nil, nil, err
		}
		return nil, map[string]string{"status": "restored", "id": in.ID}, nil
	})

	type updateCollectionsIn struct {
		ID            string   `json:"id" jsonschema:"Organization cipher UUID"`
		CollectionIDs []string `json:"collection_ids" jsonschema:"List of collection UUIDs to assign"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "update_cipher_collections",
		Description: "Update collection assignments for an organization cipher.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in updateCollectionsIn) (*mcp.CallToolResult, map[string]string, error) {
		start := time.Now()
		if strings.TrimSpace(in.ID) == "" || len(in.CollectionIDs) == 0 {
			err := errors.New("id and collection_ids are required")
			w.audit("update_cipher_collections", start, err)
			return nil, nil, err
		}
		err := w.svc.UpdateCipherCollections(ctx, in.ID, in.CollectionIDs)
		w.audit("update_cipher_collections", start, err)
		if err != nil {
			return nil, nil, err
		}
		return nil, map[string]string{"status": "updated", "id": in.ID}, nil
	})

	type shareCipherIn struct {
		ID             string   `json:"id" jsonschema:"Personal cipher UUID"`
		OrganizationID string   `json:"organization_id" jsonschema:"Target organization UUID"`
		CollectionIDs  []string `json:"collection_ids" jsonschema:"Target collection UUIDs"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "share_cipher",
		Description: "Move and re-encrypt a personal cipher into an organization and assign it to collections.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in shareCipherIn) (*mcp.CallToolResult, *vaultwarden.DecryptedCipher, error) {
		start := time.Now()
		if strings.TrimSpace(in.ID) == "" || strings.TrimSpace(in.OrganizationID) == "" || len(in.CollectionIDs) == 0 {
			err := errors.New("id, organization_id, and collection_ids are required")
			w.audit("share_cipher", start, err)
			return nil, nil, err
		}
		res, err := w.svc.ShareCipher(ctx, in.ID, in.OrganizationID, in.CollectionIDs)
		w.audit("share_cipher", start, err)
		return nil, res, err
	})

	type listFoldersOut struct {
		Folders []vaultwarden.DecryptedFolder `json:"folders"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_folders",
		Description: "List all decrypted vault folders.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, listFoldersOut, error) {
		start := time.Now()
		res, err := w.svc.ListFolders(ctx)
		w.audit("list_folders", start, err)
		return nil, listFoldersOut{Folders: res}, err
	})

	type folderNameIn struct {
		Name string `json:"name" jsonschema:"Folder name"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "create_folder",
		Description: "Create a new encrypted folder.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in folderNameIn) (*mcp.CallToolResult, *vaultwarden.DecryptedFolder, error) {
		start := time.Now()
		if strings.TrimSpace(in.Name) == "" {
			err := errors.New("name is required")
			w.audit("create_folder", start, err)
			return nil, nil, err
		}
		res, err := w.svc.CreateFolder(ctx, in.Name)
		w.audit("create_folder", start, err)
		return nil, res, err
	})

	type updateFolderIn struct {
		ID   string `json:"id" jsonschema:"Folder UUID"`
		Name string `json:"name" jsonschema:"New folder name"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "update_folder",
		Description: "Rename an existing folder.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in updateFolderIn) (*mcp.CallToolResult, *vaultwarden.DecryptedFolder, error) {
		start := time.Now()
		if strings.TrimSpace(in.ID) == "" || strings.TrimSpace(in.Name) == "" {
			err := errors.New("id and name are required")
			w.audit("update_folder", start, err)
			return nil, nil, err
		}
		res, err := w.svc.UpdateFolder(ctx, in.ID, in.Name)
		w.audit("update_folder", start, err)
		return nil, res, err
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "delete_folder",
		Description: "Delete a folder by ID (items inside become unfoldered).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in idIn) (*mcp.CallToolResult, map[string]string, error) {
		start := time.Now()
		if err := w.requireDestructive("delete_folder"); err != nil {
			w.audit("delete_folder", start, err)
			return nil, nil, err
		}
		if strings.TrimSpace(in.ID) == "" {
			err := errors.New("id is required")
			w.audit("delete_folder", start, err)
			return nil, nil, err
		}
		err := w.svc.DeleteFolder(ctx, in.ID)
		w.audit("delete_folder", start, err)
		if err != nil {
			return nil, nil, err
		}
		return nil, map[string]string{"status": "deleted", "id": in.ID}, nil
	})

	type listOrgsOut struct {
		Organizations []vaultwarden.OrganizationInfo `json:"organizations"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_organizations",
		Description: "List organizations the authenticated user belongs to.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, listOrgsOut, error) {
		start := time.Now()
		res, err := w.svc.ListOrganizations(ctx)
		w.audit("list_organizations", start, err)
		return nil, listOrgsOut{Organizations: res}, err
	})

	type listCollectionsIn struct {
		OrganizationID string `json:"organization_id,omitempty" jsonschema:"Optional organization UUID filter"`
	}
	type listCollectionsOut struct {
		Collections []vaultwarden.DecryptedCollection `json:"collections"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_collections",
		Description: "List decrypted organization collections.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in listCollectionsIn) (*mcp.CallToolResult, listCollectionsOut, error) {
		start := time.Now()
		res, err := w.svc.ListCollections(ctx, in.OrganizationID)
		w.audit("list_collections", start, err)
		return nil, listCollectionsOut{Collections: res}, err
	})

	type listSendsOut struct {
		Sends []vaultwarden.DecryptedSend `json:"sends"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "list_sends",
		Description: "List all decrypted Vaultwarden Sends.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, listSendsOut, error) {
		start := time.Now()
		res, err := w.svc.ListSends(ctx)
		w.audit("list_sends", start, err)
		return nil, listSendsOut{Sends: res}, err
	})

	type createSendIn struct {
		Name             string `json:"name" jsonschema:"Send display name"`
		Text             string `json:"text" jsonschema:"Secret text payload"`
		Notes            string `json:"notes,omitempty" jsonschema:"Optional private notes"`
		MaxAccessCount   int    `json:"max_access_count,omitempty" jsonschema:"Optional max access count (0 = unlimited)"`
		DeleteAfterHours int    `json:"delete_after_hours,omitempty" jsonschema:"Hours until deletion (default 168 / 7 days)"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "create_text_send",
		Description: "Create an encrypted text Send.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in createSendIn) (*mcp.CallToolResult, *vaultwarden.DecryptedSend, error) {
		start := time.Now()
		if strings.TrimSpace(in.Name) == "" || in.Text == "" {
			err := errors.New("name and text are required")
			w.audit("create_text_send", start, err)
			return nil, nil, err
		}
		res, err := w.svc.CreateTextSend(ctx, in.Name, in.Text, in.Notes, in.MaxAccessCount, in.DeleteAfterHours)
		w.audit("create_text_send", start, err)
		return nil, res, err
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "delete_send",
		Description: "Delete a Send by ID.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in idIn) (*mcp.CallToolResult, map[string]string, error) {
		start := time.Now()
		if err := w.requireDestructive("delete_send"); err != nil {
			w.audit("delete_send", start, err)
			return nil, nil, err
		}
		if strings.TrimSpace(in.ID) == "" {
			err := errors.New("id is required")
			w.audit("delete_send", start, err)
			return nil, nil, err
		}
		err := w.svc.DeleteSend(ctx, in.ID)
		w.audit("delete_send", start, err)
		if err != nil {
			return nil, nil, err
		}
		return nil, map[string]string{"status": "deleted", "id": in.ID}, nil
	})

	type genPasswordIn struct {
		Length  int   `json:"length,omitempty" jsonschema:"Password length between 4 and 256 (default 24)"`
		Upper   *bool `json:"upper,omitempty" jsonschema:"Include uppercase letters (default true)"`
		Lower   *bool `json:"lower,omitempty" jsonschema:"Include lowercase letters (default true)"`
		Digits  *bool `json:"digits,omitempty" jsonschema:"Include digits (default true)"`
		Symbols *bool `json:"symbols,omitempty" jsonschema:"Include symbols (default true)"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "generate_password",
		Description: "Generate a cryptographically random password.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in genPasswordIn) (*mcp.CallToolResult, map[string]string, error) {
		start := time.Now()
		length := in.Length
		if length == 0 {
			length = 24
		}
		pw, err := crypto.GeneratePassword(
			length,
			boolOr(in.Upper, true),
			boolOr(in.Lower, true),
			boolOr(in.Digits, true),
			boolOr(in.Symbols, true),
		)
		w.audit("generate_password", start, err)
		if err != nil {
			return nil, nil, err
		}
		return nil, map[string]string{"password": pw}, nil
	})

	type totpIn struct {
		CipherID string `json:"cipher_id,omitempty" jsonschema:"Cipher UUID with a TOTP secret configured"`
		Secret   string `json:"secret,omitempty" jsonschema:"Raw base32 TOTP secret or otpauth:// URI (used if cipher_id is omitted)"`
	}
	mcp.AddTool(srv, &mcp.Tool{
		Name:        "generate_totp",
		Description: "Generate the current RFC 6238 TOTP code from a cipher_id or raw TOTP secret/URI.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in totpIn) (*mcp.CallToolResult, *crypto.TOTPCode, error) {
		start := time.Now()
		secret := strings.TrimSpace(in.Secret)
		if strings.TrimSpace(in.CipherID) != "" {
			cipher, err := w.svc.GetCipher(ctx, in.CipherID)
			if err != nil {
				w.audit("generate_totp", start, err)
				return nil, nil, err
			}
			if cipher.Login == nil || cipher.Login.TOTP == "" {
				err := errors.New("cipher does not have a TOTP secret configured")
				w.audit("generate_totp", start, err)
				return nil, nil, err
			}
			secret = cipher.Login.TOTP
		}
		if secret == "" {
			err := errors.New("either cipher_id or secret is required")
			w.audit("generate_totp", start, err)
			return nil, nil, err
		}
		code, err := crypto.GenerateTOTP(secret, time.Now().UTC())
		w.audit("generate_totp", start, err)
		return nil, code, err
	})
}

func boolOr(p *bool, fallback bool) bool {
	if p == nil {
		return fallback
	}
	return *p
}
