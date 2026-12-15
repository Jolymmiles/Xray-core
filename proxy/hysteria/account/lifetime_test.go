package account

import (
	"testing"

	"github.com/xtls/xray-core/common/protocol"
)

// Adding a user whose auth is already in use replaces the entry, as a panel
// sync does, and keeps its cancellation lifetime: connections accepted for
// the displaced entry keep running, and removing the user ends them too
// (docs/FORK.md). The replacement used to get a context of its own, so a
// later removal left the displaced entry's connections alive.
func TestValidatorReplacementSharesTheRemovalLifetime(t *testing.T) {
	v := NewValidator()
	user := func() *protocol.MemoryUser {
		return &protocol.MemoryUser{Email: "u@example.test", Account: &MemoryAccount{Auth: "token"}}
	}
	for _, warm := range []bool{false, true} {
		if err := v.Add(user()); err != nil {
			t.Fatal(err)
		}
		if warm {
			v.Warmup()
		}
		displaced := v.Get("token").Account.(*MemoryAccount).Ctx
		if err := v.Add(user()); err != nil {
			t.Fatal(err)
		}
		current := v.Get("token").Account.(*MemoryAccount).Ctx
		if displaced.Err() != nil {
			t.Fatalf("warm=%v: replacing the user ended the displaced entry's lifetime", warm)
		}
		if err := v.DelByEmail("u@example.test"); err != nil {
			t.Fatal(err)
		}
		if displaced.Err() == nil || current.Err() == nil {
			t.Fatalf("warm=%v: after removal displaced=%v current=%v, want both canceled", warm, displaced.Err(), current.Err())
		}
	}
}
