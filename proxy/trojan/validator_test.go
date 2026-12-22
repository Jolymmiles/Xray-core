package trojan

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/protocol"
)

// A user refused for an email in use leaves no context behind: the validator
// lives as long as the inbound, and each refusal hung one more on its
// context. The refused account is not touched, as it may be the very account
// that is registered.
func TestValidatorLeavesARefusedAccountAlone(t *testing.T) {
	v := NewValidator(context.Background())
	registered := &MemoryAccount{Password: "one", Key: hexSha224("one")}
	if err := v.Add(&protocol.MemoryUser{Email: "u@example.test", Account: registered}); err != nil {
		t.Fatal(err)
	}
	lifetime := registered.Ctx
	refused := &MemoryAccount{Password: "two", Key: hexSha224("two")}
	for _, a := range []*MemoryAccount{refused, registered} {
		if err := v.Add(&protocol.MemoryUser{Email: "U@example.test", Account: a}); err == nil {
			t.Fatal("the validator took an email twice")
		}
	}
	if refused.Ctx != nil {
		t.Error("the refused account got a context")
	}
	if registered.Ctx != lifetime {
		t.Error("the refusal replaced the registered account's context")
	}
	if err := v.Del("u@example.test"); err != nil {
		t.Fatal(err)
	}
	if lifetime.Err() == nil {
		t.Error("the removal left the user's context running")
	}
}
