package mcpserver

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"testing"

	"github.com/gravityonee/vaultwarden-mcp/internal/vaultwarden"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type fakeVault struct {
	deleted bool
}

func (f *fakeVault) Sync(context.Context) error { return nil }
func (f *fakeVault) Status(context.Context) (*vaultwarden.VaultStatus, error) {
	return &vaultwarden.VaultStatus{BaseURL: "https://vault.local", CipherCount: 2}, nil
}
func (f *fakeVault) ListCiphers(context.Context, string, string, string, string, int, bool, bool) ([]vaultwarden.CipherSummary, error) {
	return []vaultwarden.CipherSummary{{ID: "1", Name: "Demo", Type: 1, TypeName: "login"}}, nil
}
func (f *fakeVault) GetCipher(context.Context, string) (*vaultwarden.DecryptedCipher, error) {
	return &vaultwarden.DecryptedCipher{ID: "1", Name: "Demo", Type: 1, TypeName: "login"}, nil
}
func (f *fakeVault) CreateCipher(_ context.Context, in vaultwarden.DecryptedCipher) (*vaultwarden.DecryptedCipher, error) {
	in.ID = "new-1"
	return &in, nil
}
func (f *fakeVault) UpdateCipher(_ context.Context, id string, in vaultwarden.DecryptedCipher) (*vaultwarden.DecryptedCipher, error) {
	in.ID = id
	return &in, nil
}
func (f *fakeVault) DeleteCipher(context.Context, string, bool) error {
	f.deleted = true
	return nil
}
func (f *fakeVault) RestoreCipher(context.Context, string) error { return nil }
func (f *fakeVault) UpdateCipherCollections(context.Context, string, []string) error {
	return nil
}
func (f *fakeVault) ShareCipher(_ context.Context, id, orgID string, cols []string) (*vaultwarden.DecryptedCipher, error) {
	return &vaultwarden.DecryptedCipher{ID: id, OrganizationID: orgID, CollectionIDs: cols}, nil
}
func (f *fakeVault) ListFolders(context.Context) ([]vaultwarden.DecryptedFolder, error) {
	return nil, nil
}
func (f *fakeVault) CreateFolder(_ context.Context, name string) (*vaultwarden.DecryptedFolder, error) {
	return &vaultwarden.DecryptedFolder{ID: "f-1", Name: name}, nil
}
func (f *fakeVault) UpdateFolder(_ context.Context, id, name string) (*vaultwarden.DecryptedFolder, error) {
	return &vaultwarden.DecryptedFolder{ID: id, Name: name}, nil
}
func (f *fakeVault) DeleteFolder(context.Context, string) error                 { return nil }
func (f *fakeVault) ListOrganizations(context.Context) ([]vaultwarden.OrganizationInfo, error) {
	return nil, nil
}
func (f *fakeVault) ListCollections(context.Context, string) ([]vaultwarden.DecryptedCollection, error) {
	return nil, nil
}
func (f *fakeVault) ListSends(context.Context) ([]vaultwarden.DecryptedSend, error) { return nil, nil }
func (f *fakeVault) CreateTextSend(_ context.Context, name, text, notes string, _, _ int) (*vaultwarden.DecryptedSend, error) {
	return &vaultwarden.DecryptedSend{ID: "s-1", Name: name, Text: text, Notes: notes}, nil
}
func (f *fakeVault) DeleteSend(context.Context, string) error { return nil }

func TestMCPServerToolExecutionAndDestructiveGuard(t *testing.T) {
	ctx := context.Background()
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	fv := &fakeVault{}

	srv := New(fv, logger, false, "test")
	t1, t2 := mcp.NewInMemoryTransports()

	srvSession, err := srv.Connect(ctx, t1, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer srvSession.Close()

	cli := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	cliSession, err := cli.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer cliSession.Close()

	res, err := cliSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "vault_status",
	})
	if err != nil || res.IsError {
		t.Fatalf("vault_status failed: err=%v res=%+v", err, res)
	}

	pwRes, err := cliSession.CallTool(ctx, &mcp.CallToolParams{
		Name:      "generate_password",
		Arguments: map[string]any{"length": 16},
	})
	if err != nil || pwRes.IsError {
		t.Fatalf("generate_password failed: err=%v res=%+v", err, pwRes)
	}
	var pwOut map[string]string
	if tc, ok := pwRes.Content[0].(*mcp.TextContent); ok {
		_ = json.Unmarshal([]byte(tc.Text), &pwOut)
	}
	if len(pwOut["password"]) != 16 {
		t.Fatalf("expected 16-char password, got %q", pwOut["password"])
	}

	delRes, err := cliSession.CallTool(ctx, &mcp.CallToolParams{
		Name:      "delete_cipher",
		Arguments: map[string]any{"id": "1"},
	})
	if err == nil && (delRes == nil || !delRes.IsError) {
		t.Fatal("expected delete_cipher to be blocked when allowDestructive=false")
	}
	if fv.deleted {
		t.Fatal("fakeVault.deleted should remain false when destructive mode is disabled")
	}
}
