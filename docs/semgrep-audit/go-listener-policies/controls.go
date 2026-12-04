package listenerfixtures

import (
	tls "crypto/tls"
	wire "net"
	web "net/http"

	rpc "google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

const anyIPv6 = "[::]:8443"

func wildcardTLS(config *tls.Config) (wire.Listener, error) {
	return tls.Listen("tcp6", anyIPv6, config) // finding: go-listener-wildcard-bind
}

func explicitAddress() (wire.Listener, error) {
	return wire.Listen("tcp4", "127.0.0.1:8443")
}

func socket() (wire.Listener, error) {
	return wire.Listen("unix", "listener.sock")
}

func runtimeBind(address string) (wire.Listener, error) {
	return wire.Listen("tcp", address)
}

func plaintextHTTP(address string, handler web.Handler) error {
	return web.ListenAndServe(address, handler) // finding: go-http-listener-requires-tls
}

func tlsHTTP(handler web.Handler) error {
	return web.ListenAndServeTLS(":8443", "service.pem", "service.key", handler)
}

type httpAdapter interface {
	ListenAndServe(string, web.Handler) error
}

func shadowHTTP(web httpAdapter) error {
	return web.ListenAndServe(":8443", nil)
}

func plaintextRPC() error {
	lis, err := wire.Listen("tcp", "192.0.2.10:7443")
	if err != nil {
		return err
	}
	server := rpc.NewServer(rpc.MaxRecvMsgSize(1024)) // finding: go-grpc-listener-requires-tls
	if err := server.Serve(lis); err != nil {
		return err
	}
	return nil
}

func serverTLS(config *tls.Config) error {
	lis, err := wire.Listen("tcp", "192.0.2.10:7443")
	if err != nil {
		return err
	}
	server := rpc.NewServer(rpc.Creds(credentials.NewTLS(config)))
	return server.Serve(lis)
}

func listenerTLS(config *tls.Config) error {
	lis, err := tls.Listen("tcp", "192.0.2.10:7443", config)
	if err != nil {
		return err
	}
	server := rpc.NewServer()
	return server.Serve(lis)
}

func loopbackRPC() error {
	lis, err := wire.Listen("tcp", "[::1]:7443")
	if err != nil {
		return err
	}
	server := rpc.NewServer()
	return server.Serve(lis)
}

func dynamicOptions(options ...rpc.ServerOption) error {
	lis, err := wire.Listen("tcp", "192.0.2.10:7443")
	if err != nil {
		return err
	}
	server := rpc.NewServer(options...)
	return server.Serve(lis)
}

func reassignedListener(config *tls.Config) error {
	lis, err := wire.Listen("tcp", "192.0.2.10:7443")
	if err != nil {
		return err
	}
	lis = tls.NewListener(lis, config)
	server := rpc.NewServer()
	return server.Serve(lis)
}

func otherReceiver(server *rpc.Server) error {
	lis, err := wire.Listen("tcp", "192.0.2.10:7443")
	if err != nil {
		return err
	}
	unused := rpc.NewServer()
	_ = unused
	return server.Serve(lis)
}
