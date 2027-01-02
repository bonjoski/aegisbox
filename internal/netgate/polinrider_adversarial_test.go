package netgate

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestPolinRider_Web3RPCDenyListBeatsWildcardAndAllEvasions(t *testing.T) {
	// Even with wildcard '*' and explicit infura allowlist, hard Web3 RPC deny-list MUST win.
	allowInput := []string{"*", "*.infura.io", "api.github.com"}
	proxy := NewDNSProxy(allowInput, "1.1.1.1:53")
	// Mutate caller slice after construction to verify defensive copy
	allowInput[0] = "mutated.invalid"

	blockedCases := []string{
		"mainnet.infura.io",
		"MAINNET.INFURA.IO.",
		"eth-mainnet.g.alchemy.com.",
		"cloudflare-eth.com",
		"ETH.LLAMARPC.COM..",
		"rpc.ankr.com",
		"bsc-dataseed1.binance.org",
		"BSC-DATASEED4.DEFIBIT.IO.",
		"polygon-rpc.com",
		"mainnet.base.org",
		"my-node.quicknode.pro",
		"ethereum-rpc.publicnode.com",
		"eth.drpc.org",
		// HIGH-1 bypass vectors: whitespace before trailing dot, NUL byte, slash
		"mainnet.infura.io .",
		" mainnet.infura.io",
		"mainnet.infura.io\x00",
		"bsc-dataseed1/x.binance.org",
		"empty..label.com",
	}

	for _, dom := range blockedCases {
		if proxy.IsDomainAllowed(dom) {
			t.Errorf("SECURITY BREACH: hostile/Web3 domain %q bypassed deny-list", dom)
		}
	}

	// Valid wire queries to Web3 RPC domains must fail closed with NXDOMAIN
	for _, wireDom := range []string{"mainnet.infura.io", "eth-mainnet.g.alchemy.com", "bsc-dataseed1.binance.org"} {
		q := buildMockDNSQuery(wireDom)
		resp, err := proxy.HandleDNSQuery(q)
		if !errors.Is(err, ErrDNSQueryBlocked) {
			t.Errorf("expected ErrDNSQueryBlocked for %q, got %v", wireDom, err)
		}
		if len(resp) < 4 || resp[3]&0x0f != 3 {
			t.Errorf("expected NXDOMAIN (RCODE=3) for %q", wireDom)
		}
	}

	// Legitimate developer domains still pass
	for _, allowed := range []string{"api.github.com", "registry.npmjs.org"} {
		if !proxy.IsDomainAllowed(allowed) {
			t.Errorf("expected legitimate domain %q to be allowed under wildcard policy", allowed)
		}
	}
}

func TestPolinRider_WireDNSMultiQuestionAndCompressionPointerBlocked(t *testing.T) {
	proxy := NewDNSProxy([]string{"*"}, "1.1.1.1:53")

	// HIGH-2 PoC 1: QDCOUNT=2 smuggling (api.github.com + mainnet.infura.io)
	qMulti := buildMockDNSQuery("api.github.com")
	binary.BigEndian.PutUint16(qMulti[4:6], 2)
	if _, err := proxy.HandleDNSQuery(qMulti); !errors.Is(err, ErrDNSQueryBlocked) {
		t.Fatalf("HIGH-2 BREACH: multi-question QDCOUNT=2 packet was not blocked: err=%v", err)
	}

	// HIGH-2 PoC 2: RFC 1035 compression pointer 0xC0 0x10 in question name
	qPtr := make([]byte, 32)
	binary.BigEndian.PutUint16(qPtr[0:2], 0x1234)
	binary.BigEndian.PutUint16(qPtr[4:6], 1) // QDCOUNT=1
	qPtr[12] = 0xC0
	qPtr[13] = 0x10
	if _, err := proxy.HandleDNSQuery(qPtr); err == nil {
		t.Fatalf("HIGH-2 BREACH: DNS compression pointer 0xC0 was not rejected")
	}
}

func TestPolinRider_TLS443GuardBlocksCleartextAndFragmentedHTTP(t *testing.T) {
	cleartextPayloads := [][]byte{
		[]byte("GET /c2 HTTP/1.1\r\nHost: evil.test\r\n\r\n"),
		[]byte("POST /jadesnow HTTP/1.1\r\n\r\n"),
		[]byte("HEAD / HTTP/1.1\r\n\r\n"),
		[]byte("PUT /exfil HTTP/1.1\r\n\r\n"),
		[]byte("HTTP/1.1 200 OK\r\n\r\n"),
		{0x15, 0x03, 0x03, 0x00, 0x02}, // TLS Alert, not Handshake (0x16)
		{0x16, 0x02, 0x00, 0x00, 0x02}, // SSLv2 invalid version
	}

	for _, payload := range cleartextPayloads {
		synctest.Test(t, func(t *testing.T) {
			client, server := net.Pipe()
			done := make(chan struct{})
			go func(data []byte) {
				defer close(done)
				for _, b := range data {
					if _, err := client.Write([]byte{b}); err != nil {
						return
					}
					time.Sleep(1 * time.Millisecond)
				}
				_ = client.Close()
			}(payload)

			_, err := NewTLS443GuardConn(server, 500*time.Millisecond)
			if !errors.Is(err, ErrCleartextOnTLS443Blocked) {
				t.Fatalf("expected ErrCleartextOnTLS443Blocked for payload %q, got %v", payload, err)
			}
			_ = client.Close()
			<-done
		})
	}
}

func TestPolinRider_TLS443GuardAllowsValidClientHelloAndReplaysStream(t *testing.T) {
	fullPayload := []byte{0x16, 0x03, 0x01, 0x00, 0x05, 'H', 'E', 'L', 'L', 'O'}

	client, server := net.Pipe()
	go func() {
		for _, b := range fullPayload {
			_, _ = client.Write([]byte{b})
		}
		_ = client.Close()
	}()

	guarded, err := NewTLS443GuardConn(server, 500*time.Millisecond)
	if err != nil {
		t.Fatalf("expected valid TLS ClientHello to pass, got %v", err)
	}
	defer func() { _ = guarded.Close() }()

	replayed, err := io.ReadAll(guarded)
	if err != nil {
		t.Fatalf("ReadAll on guarded conn failed: %v", err)
	}
	if !bytes.Equal(replayed, fullPayload) {
		t.Fatalf("guarded stream altered payload: got %x want %x", replayed, fullPayload)
	}
}

func TestPolinRider_TLS443GuardTimesOutStalledStreamAndN8Concurrent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = client.Write([]byte{0x16})
			time.Sleep(200 * time.Millisecond)
			_ = client.Close()
		}()
		if _, err := NewTLS443GuardConn(server, 50*time.Millisecond); !errors.Is(err, ErrCleartextOnTLS443Blocked) {
			t.Fatalf("expected fail-closed timeout error on stalled TLS443 stream, got %v", err)
		}
		<-done
	})

	// N=8 concurrent reads + mutations under -race
	proxy := NewDNSProxy([]string{"*"}, "1.1.1.1:53")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if proxy.IsDomainAllowed("mainnet.infura.io") {
					t.Errorf("concurrent Web3 RPC deny-list bypass")
				}
				if !proxy.IsDomainAllowed("api.github.com") {
					t.Errorf("concurrent legitimate domain rejected")
				}
				if j%5 == 0 {
					_ = proxy.DeniedDomains()
					proxy.AddDeniedDomain("*.evil-rpc.test")
					proxy.AddAllowedDomain("example.test")
				}
			}
		}(i)
	}
	wg.Wait()
}
