package xmc

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"io"
	stdnet "net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const waitingPlayer = "player"

var waitingPlayerID = UUID{1, 2, 3}

// loginUntilSessionCheck runs an online-mode login against a server mask whose
// session server is sessions, up to the point where the server asks it about
// the player. It returns the client's end, the shared secret and the result of
// the server's handshake.
func loginUntilSessionCheck(t *testing.T, sessions http.HandlerFunc) (client stdnet.Conn, secret []byte, handshake <-chan error) {
	t.Helper()
	api := httptest.NewServer(sessions)
	t.Cleanup(api.Close)
	verifier, err := yggdrasilVerifierFor(api.URL)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err = stdnet.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	raw, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	server, err := wrapConnServer(context.Background(), raw, latestProtocolVersion, nil, "", x509.MarshalPKCS1PrivateKey(key), publicKey, nil, verifier, nil, DefaultDataChannel, DefaultPaddingChannel)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	result := make(chan error, 1)
	go func() { result <- server.handshake() }()

	_ = client.SetDeadline(time.Now().Add(20 * time.Second))
	protocol, host, port, login := latestProtocolVersion.number, String("mc.example"), UnsignedShort(25565), Varint(2)
	if err := writePacket(client, handshakeServerboundIntention, &protocol, &host, &port, &login); err != nil {
		t.Fatal(err)
	}
	name, id := String(waitingPlayer), waitingPlayerID
	if err := writePacket(client, latestProtocolVersion.login.serverboundLoginStart, &name, &id); err != nil {
		t.Fatal(err)
	}
	request, err := readPacket(bufio.NewReader(client))
	if err != nil {
		t.Fatal(err)
	}
	var (
		serverID         String
		serverKey, token Bytes
		authenticate     Boolean
	)
	if err := request.readFields(&serverID, &serverKey, &token, &authenticate); err != nil {
		t.Fatal(err)
	}
	secret = make([]byte, 16)
	_, _ = rand.Read(secret)
	encryptedSecret, err := rsa.EncryptPKCS1v15(rand.Reader, &key.PublicKey, secret)
	if err != nil {
		t.Fatal(err)
	}
	encryptedToken, err := rsa.EncryptPKCS1v15(rand.Reader, &key.PublicKey, token)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePacket(client, latestProtocolVersion.login.serverboundKey, (*Bytes)(&encryptedSecret), (*Bytes)(&encryptedToken)); err != nil {
		t.Fatal(err)
	}
	return client, secret, result
}

// While the session server does not know the player yet, the login asks again
// for up to yggdrasilVerifyTimeout. It stops when the client is gone, also when
// the client had sent more before it left: nobody waits for the answer, and a
// peer needs no account to get here.
func TestSessionCheckEndsWithTheClient(t *testing.T) {
	for _, tc := range []struct {
		name string
		sent []string
	}{
		{"silent", nil},
		{"with data unread", []string{"x"}},
		{"with data in many pieces", strings.Split(strings.Repeat("x", 20), "")},
		{"with a buffer of data", []string{strings.Repeat("x", 4096)}},
		{"with more than the login takes", []string{strings.Repeat("x", 4*readAheadLimit)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			asked := make(chan struct{}, 1)
			client, _, handshake := loginUntilSessionCheck(t, func(w http.ResponseWriter, _ *http.Request) {
				select {
				case asked <- struct{}{}:
				default:
				}
				w.WriteHeader(http.StatusNoContent)
			})
			<-asked
			for _, piece := range tc.sent {
				_, _ = io.WriteString(client, piece) // the server may have closed the connection
				time.Sleep(time.Millisecond)
			}
			_ = client.Close()
			select {
			case err := <-handshake:
				if err == nil {
					t.Fatal("the login of a client that left succeeded")
				}
			case <-time.After(yggdrasilVerifyTimeout / 2):
				t.Fatal("the login still asks the session server about a client that left")
			}
		})
	}
}

// Bytes that a client sends while the login waits belong to the login's next
// packet, however they are split.
func TestSessionCheckKeepsWhatTheClientSends(t *testing.T) {
	known := make(chan struct{})
	client, secret, handshake := loginUntilSessionCheck(t, func(w http.ResponseWriter, _ *http.Request) {
		select {
		case <-known:
			_, _ = fmt.Fprintf(w, `{"id":%q,"name":%q}`, fmt.Sprintf("%x", waitingPlayerID[:]), waitingPlayer)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	})
	go func() { _, _ = io.Copy(io.Discard, client) }()

	var acknowledged strings.Builder
	encrypted, err := newCryptoWriter(&acknowledged, secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePacket(encrypted, latestProtocolVersion.login.serverboundLoginAcknowledged); err != nil {
		t.Fatal(err)
	}
	for _, b := range []byte(acknowledged.String()) {
		if _, err := client.Write([]byte{b}); err != nil {
			t.Fatal(err)
		}
	}
	close(known)
	select {
	case err := <-handshake:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(yggdrasilVerifyTimeout / 2):
		t.Fatal("the login did not take the packet that arrived while it waited")
	}
}
