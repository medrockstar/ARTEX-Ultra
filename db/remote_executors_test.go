package db

import (
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/security/secretbox"
)

// TestRemoteExecutorCrud: save → list/get (sealed, no plaintext leak) →
// update without credential → credential rotation → delete. Skips without PG.
func TestRemoteExecutorCrud(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	// Attach a secretbox so SaveRemoteExecutor can actually seal credentials.
	box, err := secretbox.LoadOrCreateKey(t.TempDir())
	if err != nil {
		t.Fatalf("secretbox: %v", err)
	}
	d = d.WithSecrets(box)
	if err := applySchemaWithRetry(t.Context(), d.DB, nil); err != nil {
		t.Fatalf("schema: %v", err)
	}
	name := fmt.Sprintf("kali-%d", time.Now().UnixNano())
	id, err := d.SaveRemoteExecutor(&RemoteExecutor{
		Name: name, Host: "10.0.0.42", Username: "kali", Platform: "kali", Enabled: true,
	}, "hunter2", "")
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	if id == 0 {
		t.Fatal("save returned zero id")
	}
	// List must expose flags, never plaintext.
	list, err := d.RemoteExecutors()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var found *RemoteExecutor
	for _, e := range list {
		if e.Name == name {
			found = e
		}
	}
	if found == nil {
		t.Fatal("saved executor missing from list")
	}
	if !found.HasAuth || found.HasKey {
		t.Fatalf("flags wrong: has_auth=%v has_key=%v", found.HasAuth, found.HasKey)
	}
	// Sealed credential must round-trip through Open, never stored plaintext.
	got, err := d.GetRemoteExecutor(found.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Auth == "hunter2" {
		t.Fatal("credential stored in plaintext")
	}
	plain, err := d.OpenRemoteExecutorAuth(got.Auth)
	if err != nil {
		t.Fatalf("open auth: %v", err)
	}
	if plain != "hunter2" {
		t.Fatalf("open auth round-trip failed: %q", plain)
	}
	// Update without credential keeps the stored one; rotate with a new one.
	if _, err := d.SaveRemoteExecutor(&RemoteExecutor{
		ID: found.ID, Name: name, Host: "10.0.0.42", Username: "root", Platform: "kali", Enabled: false,
	}, "", ""); err != nil {
		t.Fatalf("update no-auth: %v", err)
	}
	kept, err := d.GetRemoteExecutor(found.ID)
	if err != nil {
		t.Fatal(err)
	}
	if kept.Username != "root" || !kept.HasAuth || kept.Enabled {
		t.Fatalf("update lost fields: %+v", kept)
	}
	if _, err := d.SaveRemoteExecutor(&RemoteExecutor{
		ID: found.ID, Name: name, Host: "10.0.0.42", Username: "root", Platform: "kali", Enabled: true,
	}, "newpass", ""); err != nil {
		t.Fatalf("update rotate: %v", err)
	}
	rot, err := d.GetRemoteExecutor(found.ID)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := d.OpenRemoteExecutorAuth(rot.Auth); err != nil || p != "newpass" {
		t.Fatalf("rotation not applied: %q %v", p, err)
	}
	// Delete.
	if err := d.DeleteRemoteExecutor(found.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := d.GetRemoteExecutor(found.ID); err != ErrExecutorNotFound {
		t.Fatalf("want ErrExecutorNotFound after delete, got %v", err)
	}
	// Validation: missing required fields.
	if _, err := d.SaveRemoteExecutor(&RemoteExecutor{Host: "h", Username: "u"}, "", ""); err != ErrExecutorInvalid {
		t.Fatalf("want ErrExecutorInvalid for missing name, got %v", err)
	}
	if _, err := d.SaveRemoteExecutor(&RemoteExecutor{Name: "n", Host: "h", Username: "u"}, "", ""); err != ErrExecutorInvalid {
		t.Fatalf("want ErrExecutorInvalid for no credential, got %v", err)
	}
}
