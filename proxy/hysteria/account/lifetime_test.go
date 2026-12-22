package account

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/protocol"
)

// Adding a user whose auth is already in use replaces the entry, as a panel
// sync does, and keeps its cancellation lifetime: connections accepted for
// the displaced entry keep running, and removing the user ends them too
// (docs/FORK.md). The replacement used to get a context of its own, so a
// later removal left the displaced entry's connections alive.
func TestValidatorReplacementSharesTheRemovalLifetime(t *testing.T) {
	v := NewValidator(context.Background())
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

// Removing an email removes every auth added under it, and ends their
// connections (docs/FORK.md): the removal took only the auth the email index
// held, and the others kept authenticating.
func TestValidatorRemovesEveryAuthOfAnEmail(t *testing.T) {
	for _, warm := range []bool{false, true} {
		v := NewValidator(context.Background())
		first := &MemoryAccount{Auth: "first"}
		second := &MemoryAccount{Auth: "second"}
		for _, a := range []*MemoryAccount{first, second} {
			if err := v.Add(&protocol.MemoryUser{Email: "u@example.test", Account: a}); err != nil {
				t.Fatal(err)
			}
		}
		if warm {
			v.Warmup()
		}
		if err := v.DelByEmail("u@example.test"); err != nil {
			t.Fatal(err)
		}
		if v.Get("first") != nil || v.Get("second") != nil || v.GetCount() != 0 {
			t.Fatalf("warm=%v: after removal first=%v second=%v count=%d", warm, v.Get("first") != nil, v.Get("second") != nil, v.GetCount())
		}
		if first.Ctx.Err() == nil || second.Ctx.Err() == nil {
			t.Fatalf("warm=%v: after removal first=%v second=%v, want both canceled", warm, first.Ctx.Err(), second.Ctx.Err())
		}
	}
}

// Removing an empty email is refused, as by the other inbounds
// (docs/FORK.md): users without an email share it, and a removal by it would
// remove and disconnect all of them.
func TestValidatorRefusesToRemoveAnEmptyEmail(t *testing.T) {
	v := NewValidator(context.Background())
	accounts := []*MemoryAccount{{Auth: "first"}, {Auth: "second"}}
	for _, a := range accounts {
		if err := v.Add(&protocol.MemoryUser{Account: a}); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.DelByEmail(""); err == nil {
		t.Error("the removal of an empty email succeeded")
	}
	for _, a := range accounts {
		if v.Get(a.Auth) == nil || a.Ctx.Err() != nil {
			t.Errorf("the user %q without an email was removed", a.Auth)
		}
	}
}
