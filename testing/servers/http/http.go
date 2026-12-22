package tcp

import (
	stdnet "net"
	"net/http"

	"github.com/xtls/xray-core/common/net"
)

type Server struct {
	Port        net.Port
	PathHandler map[string]http.HandlerFunc
	server      *http.Server
}

func (s *Server) ServeHTTP(resp http.ResponseWriter, req *http.Request) {
	if req.URL.Path == "/" {
		resp.Header().Set("Content-Type", "text/plain; charset=utf-8")
		resp.WriteHeader(http.StatusOK)
		resp.Write([]byte("Home"))
		return
	}

	handler, found := s.PathHandler[req.URL.Path]
	if found {
		handler(resp, req)
	}
}

// Start listens before it returns, on Port or with Port 0 on a free port it
// then stores in Port, so a request sent right after it reaches
// the server: under load, a listener opened in the serving goroutine was not
// there yet, and a proxied request got "connection refused".
func (s *Server) Start() (net.Destination, error) {
	s.server = &http.Server{
		Addr:    "127.0.0.1:" + s.Port.String(),
		Handler: s,
	}
	listener, err := stdnet.Listen("tcp", s.server.Addr)
	if err != nil {
		return net.Destination{}, err
	}
	// Port 0 takes a free port from the system, with no gap between picking
	// it and listening on it in which another test can take it.
	s.Port = net.Port(listener.Addr().(*stdnet.TCPAddr).Port)
	go s.server.Serve(listener)
	return net.TCPDestination(net.LocalHostIP, s.Port), nil
}

func (s *Server) Close() error {
	return s.server.Close()
}
