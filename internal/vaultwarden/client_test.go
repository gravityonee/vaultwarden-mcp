package vaultwarden

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gravityonee/vaultwarden-mcp/internal/config"
	"github.com/gravityonee/vaultwarden-mcp/internal/crypto"
)

func TestClientSyncListCreateAndGetCipher(t *testing.T) {
	email := "alice@example.com"
	masterPw := "correct-horse-battery-staple"

	masterKey, err := crypto.DeriveMasterKey(masterPw, email, crypto.KDFPBKDF2SHA256, 1000, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	stretched, err := crypto.StretchKey(masterKey)
	if err != nil {
		t.Fatal(err)
	}

	rawUserSym := make([]byte, 64)
	if _, err := rand.Read(rawUserSym); err != nil {
		t.Fatal(err)
	}
	userSym, err := crypto.SplitSymmetricKey(rawUserSym)
	if err != nil {
		t.Fatal(err)
	}
	encProfileKey, err := crypto.EncryptBytes(rawUserSym, stretched)
	if err != nil {
		t.Fatal(err)
	}

	encCipherName, _ := crypto.EncryptString("GitHub", userSym)
	encUser, _ := crypto.EncryptString("octocat", userSym)
	encPass, _ := crypto.EncryptString("s3cr3t!", userSym)
	encOldPass, _ := crypto.EncryptString("old-s3cr3t", userSym)
	encFolder, _ := crypto.EncryptString("Work", userSym)

	var createdCipher *apiCipher
	tokenCount := 0
	force401Once := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/identity/connect/token":
			tokenCount++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": fmt.Sprintf("tok-%d", tokenCount),
				"expires_in":   3600,
			})
		case r.URL.Path == "/identity/accounts/prelogin":
			_ = json.NewEncoder(w).Encode(preloginResponse{
				Kdf:           crypto.KDFPBKDF2SHA256,
				KdfIterations: 1000,
			})
		case r.URL.Path == "/api/sync":
			ciphers := []apiCipher{
				{
					ID:   "c-1",
					Type: CipherTypeLogin,
					Name: encCipherName,
					Login: &apiLogin{
						Username: &encUser,
						Password: &encPass,
					},
				},
			}
			if createdCipher != nil {
				ciphers = append(ciphers, *createdCipher)
			}
			_ = json.NewEncoder(w).Encode(apiSyncResponse{
				Profile: apiProfile{
					ID:    "u-1",
					Email: email,
					Key:   encProfileKey,
				},
				Folders: []apiFolder{
					{ID: "f-1", Name: encFolder},
				},
				Ciphers: ciphers,
			})
		case r.URL.Path == "/api/ciphers" && r.Method == http.MethodPost:
			var req apiCipher
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			req.ID = "c-2"
			createdCipher = &req
			_ = json.NewEncoder(w).Encode(req)
		case strings.HasPrefix(r.URL.Path, "/api/ciphers/c-1") && r.Method == http.MethodGet:
			if force401Once {
				force401Once = false
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(apiCipher{
				ID:   "c-1",
				Type: CipherTypeLogin,
				Name: encCipherName,
				Login: &apiLogin{
					Username: &encUser,
					Password: &encPass,
				},
				PasswordHistory: []apiPasswordHistory{
					{LastUsedDate: "2026-01-01T00:00:00Z", Password: encOldPass},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := &config.Config{
		BaseURL:        srv.URL,
		ClientID:       "user.123",
		ClientSecret:   "sec-456",
		MasterPassword: masterPw,
		Transport:      "stdio",
		RequestTimeout: 5 * time.Second,
	}
	client := NewClient(cfg)
	defer client.Close()

	ctx := context.Background()
	status, err := client.Status(ctx)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status.CipherCount != 1 || status.FolderCount != 1 {
		t.Fatalf("unexpected counts: %+v", status)
	}

	summaries, err := client.ListCiphers(ctx, "git", "", "", "", 0, false, false)
	if err != nil || len(summaries) != 1 || summaries[0].Username != "octocat" {
		t.Fatalf("ListCiphers: err=%v summaries=%+v", err, summaries)
	}

	full, err := client.GetCipher(ctx, "c-1")
	if err != nil || full.Login == nil || full.Login.Password != "s3cr3t!" {
		t.Fatalf("GetCipher: err=%v full=%+v", err, full)
	}
	if len(full.PasswordHistory) != 1 || full.PasswordHistory[0].Password != "old-s3cr3t" {
		t.Fatalf("expected decrypted password history, got %+v", full.PasswordHistory)
	}

	// Simulate mid-session token revocation (HTTP 401) and verify automatic re-auth retry.
	force401Once = true
	if _, err := client.GetCipher(ctx, "c-1"); err != nil {
		t.Fatalf("expected GetCipher to recover from 401, got %v", err)
	}
	if tokenCount < 2 {
		t.Fatalf("expected re-authentication on 401, tokenCount=%d", tokenCount)
	}

	created, err := client.CreateCipher(ctx, DecryptedCipher{
		Type: CipherTypeLogin,
		Name: "Prod DB",
		Login: &LoginData{
			Username: "admin",
			Password: "db-password-99",
		},
	})
	if err != nil || created.ID != "c-2" || created.Login.Password != "db-password-99" {
		t.Fatalf("CreateCipher: err=%v created=%+v", err, created)
	}

	folders, err := client.ListFolders(ctx)
	if err != nil || len(folders) != 1 || folders[0].Name != "Work" {
		t.Fatalf("ListFolders: err=%v folders=%+v", err, folders)
	}

	for _, badID := range []string{"", ".", "..", "../admin", "a/b", "id?x=1"} {
		if _, err := client.GetCipher(ctx, badID); err == nil {
			t.Fatalf("expected GetCipher(%q) to fail validation", badID)
		}
		if err := client.DeleteCipher(ctx, badID, true); err == nil {
			t.Fatalf("expected DeleteCipher(%q) to fail validation", badID)
		}
	}
}
