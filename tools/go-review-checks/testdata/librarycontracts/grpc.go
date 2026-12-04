package librarycontracts

import "google.golang.org/grpc"

func closeSkipped(target string, skip bool, options ...grpc.DialOption) error {
	conn, err := grpc.NewClient(target, options...) // want `can return with the gRPC client connection still open`
	if err != nil {
		return err
	}
	if skip {
		return nil
	}
	defer conn.Close()
	conn.Connect()
	return nil
}

func closesClient(target string, options ...grpc.DialOption) error {
	conn, err := grpc.NewClient(target, options...)
	if err != nil {
		return err
	}
	alias := conn
	defer alias.Close()
	conn.Connect()
	return nil
}

func returnsClient(target string, options ...grpc.DialOption) (*grpc.ClientConn, error) {
	conn, err := grpc.NewClient(target, options...)
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func transfersClient(target string, owner func(*grpc.ClientConn), options ...grpc.DialOption) error {
	conn, err := grpc.NewClient(target, options...)
	if err != nil {
		return err
	}
	owner(conn)
	return nil
}

func leavesLegacyDialOpen(target string, options ...grpc.DialOption) error {
	conn, err := grpc.Dial(target, options...) // want `can return with the gRPC client connection still open`
	if err != nil {
		return err
	}
	conn.Connect()
	return nil
}
