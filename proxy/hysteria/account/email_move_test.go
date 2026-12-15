package account

import (
	"testing"

	"github.com/xtls/xray-core/common/protocol"
)

// Moving one auth of an email to another email leaves the email lookup on
// the auth that keeps it (docs/FORK.md); the index lost the email while
// that auth still authenticated.
func TestValidatorKeepsTheEmailOfARemainingAuth(t *testing.T) {
	v := NewValidator()
	add := func(auth, email string) *protocol.MemoryUser {
		u := &protocol.MemoryUser{Email: email, Account: &MemoryAccount{Auth: auth}}
		if err := v.Add(u); err != nil {
			t.Fatal(err)
		}
		return u
	}
	first := add("first", "same")
	add("second", "same")
	v.Warmup()
	moved := add("second", "moved")
	if v.GetByEmail("same") != first {
		t.Errorf("email lookup=%v, auth alive=%v, count=%d", v.GetByEmail("same"), v.Get("first") == first, v.GetCount())
	}
	if err := v.DelByEmail("same"); err != nil {
		t.Fatal(err)
	}
	if v.Get("first") != nil || v.Get("second") != moved || moved.Account.(*MemoryAccount).Ctx.Err() != nil {
		t.Fatal("removing the old email did not remove its remaining auth alone")
	}
}
