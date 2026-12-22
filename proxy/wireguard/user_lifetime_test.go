package wireguard

import (
	"context"
	"net/netip"
	"testing"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/utils"
)

// Adding a peer whose key is already in use updates it, as a panel sync
// does, and keeps its cancellation lifetime: connections accepted for the
// displaced entry keep running, and removing the peer ends them too
// (docs/FORK.md). The update used to get a context of its own, so a later
// removal left the displaced entry's connections alive.
func TestAddUserUpdateSharesTheRemovalLifetime(t *testing.T) {
	pub := [32]byte{7}
	s := &Server{
		ctx:      context.Background(),
		users:    &utils.TypedSyncMap[[32]byte, *protocol.MemoryUser]{},
		dev:      authenticatedTestDevice(t, [32]byte{1}, "198.51.100.10:51820", "10.0.0.2/32"),
		presence: newWireGuardPresence(),
	}
	user := func() *protocol.MemoryUser {
		return &protocol.MemoryUser{Email: "peer@example.test", Account: &MemoryAccount{
			Pub: pub, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.0.0.7/32")},
		}}
	}
	if err := s.AddUser(context.Background(), user()); err != nil {
		t.Fatal(err)
	}
	displaced, _ := s.users.Load(pub)
	displacedCtx := displaced.Account.(*MemoryAccount).Ctx
	if err := s.AddUser(context.Background(), user()); err != nil {
		t.Fatal(err)
	}
	current, _ := s.users.Load(pub)
	currentCtx := current.Account.(*MemoryAccount).Ctx
	if displacedCtx.Err() != nil {
		t.Fatal("updating the peer ended the displaced entry's lifetime")
	}
	if err := s.RemoveUser(context.Background(), "peer@example.test"); err != nil {
		t.Fatal(err)
	}
	if displacedCtx.Err() == nil || currentCtx.Err() == nil {
		t.Fatalf("after removal displaced=%v current=%v, want both canceled", displacedCtx.Err(), currentCtx.Err())
	}
}

// Removing an email removes every peer added under it and ends their
// connections (docs/FORK.md): the removal took the first peer it found and
// left the others registered.
func TestRemoveUserRemovesEveryPeerOfAnEmail(t *testing.T) {
	s := &Server{
		ctx:      context.Background(),
		users:    &utils.TypedSyncMap[[32]byte, *protocol.MemoryUser]{},
		dev:      authenticatedTestDevice(t, [32]byte{1}, "198.51.100.10:51820", "10.0.0.2/32"),
		presence: newWireGuardPresence(),
	}
	var accounts []*MemoryAccount
	for i, ip := range []string{"10.0.0.7/32", "10.0.0.8/32"} {
		a := &MemoryAccount{Pub: [32]byte{byte(7 + i)}, AllowedIPs: []netip.Prefix{netip.MustParsePrefix(ip)}}
		if err := s.AddUser(context.Background(), &protocol.MemoryUser{Email: "same@example.test", Account: a}); err != nil {
			t.Fatal(err)
		}
		accounts = append(accounts, a)
	}
	if err := s.RemoveUser(context.Background(), "same@example.test"); err != nil {
		t.Fatal(err)
	}
	if u := s.GetUser(context.Background(), "same@example.test"); u != nil {
		t.Fatal("a peer of the removed email is still registered")
	}
	for i, a := range accounts {
		if a.Ctx.Err() == nil {
			t.Fatalf("peer %d of the removed email was not canceled", i)
		}
	}
}

// Removing an empty email is refused, as by the other inbounds
// (docs/FORK.md): peers without an email share it, and a removal by it would
// remove and disconnect all of them.
func TestRemoveUserRefusesAnEmptyEmail(t *testing.T) {
	s := &Server{
		ctx:      context.Background(),
		users:    &utils.TypedSyncMap[[32]byte, *protocol.MemoryUser]{},
		dev:      authenticatedTestDevice(t, [32]byte{1}, "198.51.100.10:51820", "10.0.0.2/32"),
		presence: newWireGuardPresence(),
	}
	var accounts []*MemoryAccount
	for i, ip := range []string{"10.0.0.7/32", "10.0.0.8/32"} {
		a := &MemoryAccount{Pub: [32]byte{byte(7 + i)}, AllowedIPs: []netip.Prefix{netip.MustParsePrefix(ip)}}
		if err := s.AddUser(context.Background(), &protocol.MemoryUser{Account: a}); err != nil {
			t.Fatal(err)
		}
		accounts = append(accounts, a)
	}
	if err := s.RemoveUser(context.Background(), ""); err == nil {
		t.Error("the removal of an empty email succeeded")
	}
	for i, a := range accounts {
		if _, found := s.users.Load(a.Pub); !found || a.Ctx.Err() != nil {
			t.Errorf("peer %d without an email was removed", i)
		}
	}
}
