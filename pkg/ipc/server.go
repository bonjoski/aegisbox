package ipc

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	ipcv1 "github.com/bonjoski/aegisbox/pkg/ipc/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const (
	// MaxGRPCMsgSize caps incoming and outgoing gRPC messages (4 MiB).
	MaxGRPCMsgSize = 4 * 1024 * 1024
	// DefaultGRPCConnectionTimeout bounds initial gRPC transport handshake duration.
	DefaultGRPCConnectionTimeout = 10 * time.Second
	// DefaultMaxConcurrentStreams caps concurrent HTTP/2 streams per gRPC connection.
	DefaultMaxConcurrentStreams uint32 = 128
)

// DefaultGRPCServerOptions returns hardened message-size, handshake, stream, and keepalive options
// shared by all aegisbox gRPC servers.
func DefaultGRPCServerOptions() []grpc.ServerOption {
	return []grpc.ServerOption{
		grpc.MaxRecvMsgSize(MaxGRPCMsgSize),
		grpc.MaxSendMsgSize(MaxGRPCMsgSize),
		grpc.ConnectionTimeout(DefaultGRPCConnectionTimeout),
		grpc.MaxConcurrentStreams(DefaultMaxConcurrentStreams),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			MaxConnectionIdle:     5 * time.Minute,
			MaxConnectionAge:      30 * time.Minute,
			MaxConnectionAgeGrace: 10 * time.Second,
			Time:                  2 * time.Minute,
			Timeout:               20 * time.Second,
		}),
	}
}

// Server wraps the gRPC server and enforces token authentication across all methods.
type Server struct {
	grpcServer      *grpc.Server
	tokens          *TokenStore
	activeListeners []*trackedListener
	mu              sync.Mutex
	running         bool
	stopped         bool
}

type trackedListener struct {
	net.Listener
	mu     sync.Mutex
	closed bool
	conns  map[*trackedConn]struct{}
}

type trackedConn struct {
	net.Conn
	parent   *trackedListener
	once     sync.Once
	closeErr error
}

func newTrackedListener(l net.Listener) *trackedListener {
	return &trackedListener{
		Listener: l,
		conns:    make(map[*trackedConn]struct{}),
	}
}

func (tl *trackedListener) Accept() (net.Conn, error) {
	c, err := tl.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tc := &trackedConn{Conn: c, parent: tl}
	tl.mu.Lock()
	if tl.closed {
		tl.mu.Unlock()
		_ = c.Close()
		return nil, net.ErrClosed
	}
	tl.conns[tc] = struct{}{}
	tl.mu.Unlock()
	return tc, nil
}

func (tl *trackedListener) remove(tc *trackedConn) {
	tl.mu.Lock()
	delete(tl.conns, tc)
	tl.mu.Unlock()
}

func (tl *trackedListener) closeAllConns() {
	if tl == nil {
		return
	}
	tl.mu.Lock()
	tl.closed = true
	conns := make([]*trackedConn, 0, len(tl.conns))
	for tc := range tl.conns {
		conns = append(conns, tc)
	}
	tl.mu.Unlock()

	for _, tc := range conns {
		_ = tc.Close()
	}
}

func (tc *trackedConn) Close() error {
	tc.once.Do(func() {
		tc.parent.remove(tc)
		tc.closeErr = tc.Conn.Close()
	})
	return tc.closeErr
}

// NewServer initializes an IPC server with an integrated session token store.
func NewServer(tokens *TokenStore) *Server {
	if tokens == nil {
		tokens = NewTokenStore(24 * time.Hour)
	}

	s := &Server{
		tokens: tokens,
	}

	authUnaryInterceptor := func(
		ctx context.Context,
		req any,
		info *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler,
	) (any, error) {
		// Handshake does not require a prior session token
		if info.FullMethod == "/aegisbox.daemon.v1.AegisboxDaemonService/Handshake" {
			return handler(ctx, req)
		}

		md, ok := metadata.FromIncomingContext(ctx)
		if !ok {
			return nil, status.Error(codes.Unauthenticated, "missing metadata context")
		}

		tokenVals := md.Get("x-aegisbox-session-token")
		if len(tokenVals) == 0 || !s.tokens.ValidateToken(tokenVals[0]) {
			return nil, status.Error(codes.Unauthenticated, "invalid or expired session token")
		}

		return handler(ctx, req)
	}

	authStreamInterceptor := func(
		srv any,
		ss grpc.ServerStream,
		info *grpc.StreamServerInfo,
		handler grpc.StreamHandler,
	) error {
		ctx := ss.Context()
		md, ok := metadata.FromIncomingContext(ctx)
		if !ok {
			return status.Error(codes.Unauthenticated, "missing metadata context")
		}

		tokenVals := md.Get("x-aegisbox-session-token")
		if len(tokenVals) == 0 || !s.tokens.ValidateToken(tokenVals[0]) {
			return status.Error(codes.Unauthenticated, "invalid or expired session token")
		}

		return handler(srv, ss)
	}

	opts := append(DefaultGRPCServerOptions(),
		grpc.UnaryInterceptor(authUnaryInterceptor),
		grpc.StreamInterceptor(authStreamInterceptor),
	)
	s.grpcServer = grpc.NewServer(opts...)

	return s
}

// RegisterDaemonService binds the AegisboxDaemonService implementation to this server.
func (s *Server) RegisterDaemonService(impl ipcv1.AegisboxDaemonServiceServer) {
	ipcv1.RegisterAegisboxDaemonServiceServer(s.grpcServer, impl)
}

// Serve starts the server on the provided secure listener.
func (s *Server) Serve(l net.Listener) error {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return grpc.ErrServerStopped
	}
	grpcSrv := s.grpcServer
	s.mu.Unlock()

	if l != nil && l.Addr() != nil && l.Addr().Network() == "unix" {
		if err := s.tokens.WriteAdminSecretFile(l.Addr().String()); err != nil {
			return err
		}
		defer func() { _ = s.tokens.CleanupAdminSecretFile() }()
	}

	var tl *trackedListener
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return grpc.ErrServerStopped
	}
	if l != nil {
		tl = newTrackedListener(l)
		s.activeListeners = append(s.activeListeners, tl)
	}
	s.running = true
	s.mu.Unlock()

	serveListener := l
	if tl != nil {
		serveListener = tl
	}
	err := grpcSrv.Serve(serveListener)

	s.mu.Lock()
	stopped := s.stopped
	s.running = false
	s.mu.Unlock()

	if stopped && errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// TokenStore returns the underlying token manager.
func (s *Server) TokenStore() *TokenStore {
	return s.tokens
}

// GracefulStop gracefully stops the gRPC server and closes the listener without holding s.mu across blocking calls.
// If graceful shutdown does not complete within 5s, it falls back to forceful Stop().
func (s *Server) GracefulStop() {
	s.GracefulStopWithTimeout(5 * time.Second)
}

func (s *Server) closeAllTrackedListeners() {
	s.mu.Lock()
	listeners := s.activeListeners
	s.activeListeners = nil
	s.mu.Unlock()

	for _, tl := range listeners {
		tl.closeAllConns()
	}
}

// GracefulStopWithTimeout gracefully stops the gRPC server, falling back to Stop() if timeout elapses.
func (s *Server) GracefulStopWithTimeout(timeout time.Duration) {
	s.mu.Lock()
	s.stopped = true
	s.running = false
	grpcSrv := s.grpcServer
	s.mu.Unlock()

	if grpcSrv != nil {
		if timeout > 0 {
			timer := time.AfterFunc(timeout, func() {
				s.closeAllTrackedListeners()
				grpcSrv.Stop()
			})
			grpcSrv.GracefulStop()
			timer.Stop()
		} else {
			grpcSrv.GracefulStop()
		}
	}
	s.closeAllTrackedListeners()
	_ = s.tokens.CleanupAdminSecretFile()
}

// Stop forcefully terminates the server without holding s.mu across blocking calls.
func (s *Server) Stop() {
	s.mu.Lock()
	s.stopped = true
	s.running = false
	grpcSrv := s.grpcServer
	s.mu.Unlock()

	s.closeAllTrackedListeners()
	if grpcSrv != nil {
		grpcSrv.Stop()
	}
	_ = s.tokens.CleanupAdminSecretFile()
}
