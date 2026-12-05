package device

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"

	wgdevice "github.com/metacubex/wireguard-go/device"
	"golang.org/x/crypto/chacha20poly1305"
)

func newTestAwgDevice() *Device {
	dev := &Device{log: wgdevice.NewLogger(wgdevice.LogLevelSilent, "")}
	var h1, h2, h3, h4 UintRange
	h1.FromUint32(MessageInitiationType, MessageInitiationType)
	h2.FromUint32(MessageResponseType, MessageResponseType)
	h3.FromUint32(MessageCookieReplyType, MessageCookieReplyType)
	h4.FromUint32(MessageTransportType, MessageTransportType)
	dev.headers.init.Store(h1)
	dev.headers.response.Store(h2)
	dev.headers.cookie.Store(h3)
	dev.headers.transport.Store(h4)
	return dev
}

func TestNegativeObfLenRejected(t *testing.T) {
	for _, spec := range []string{"<r -1>", "<rc -5>", "<rd -2>", "<dz -1>"} {
		if _, err := newObfChain(spec); err == nil {
			t.Fatalf("newObfChain(%q) succeeded, want error for negative length", spec)
		}
	}
	for _, spec := range []string{"<r 0>", "<rc 0>", "<rd 0>", "<dz 0>"} {
		chain, err := newObfChain(spec)
		if err != nil {
			t.Fatalf("newObfChain(%q) failed: %v", spec, err)
		}
		if chain == nil || chain.ObfuscatedLen(0) != 0 {
			t.Fatalf("newObfChain(%q) len = %v, want 0", spec, chain)
		}
	}
}

func TestJunkMinGreaterThanMaxRejected(t *testing.T) {
	dev := newTestAwgDevice()
	if err := dev.IpcSet("jc=2\njmin=10\njmax=100\n"); err != nil {
		t.Fatalf("initial junk config failed: %v", err)
	}
	// Raising both bounds together must succeed even when new jmin > old jmax.
	if err := dev.IpcSet("jmin=500\njmax=1000\n"); err != nil {
		t.Fatalf("raising both jmin and jmax failed: %v", err)
	}
	if dev.junk.min.Load() != 500 || dev.junk.max.Load() != 1000 {
		t.Fatalf("got jmin=%d jmax=%d, want 500/1000", dev.junk.min.Load(), dev.junk.max.Load())
	}
	// jmin == jmax stays legal.
	if err := dev.IpcSet("jmin=600\njmax=600\n"); err != nil {
		t.Fatalf("equal jmin==jmax failed: %v", err)
	}
	// jmin > jmax must be rejected atomically without mutating headers, paddings, or junk.
	if err := dev.IpcSet("h1=100\ns1=12\ns4=20\n"); err != nil {
		t.Fatalf("baseline header/padding config failed: %v", err)
	}
	wantH1 := dev.headers.init.Load()
	if err := dev.IpcSet("h1=200\ns1=40\ns4=64\njc=9\njmin=700\njmax=600\n"); err == nil {
		t.Fatal("expected error for jmin > jmax")
	}
	if dev.headers.init.Load() != wantH1 {
		t.Fatalf("rejected config mutated h1: got %+v, want %+v", dev.headers.init.Load(), wantH1)
	}
	if dev.paddings.init.Load() != 12 || dev.paddings.transport.Load() != 20 {
		t.Fatalf("rejected config mutated paddings: s1=%d s4=%d, want 12/20", dev.paddings.init.Load(), dev.paddings.transport.Load())
	}
	if dev.junk.count.Load() != 2 || dev.junk.min.Load() != 600 || dev.junk.max.Load() != 600 {
		t.Fatalf("rejected config mutated device: jc=%d jmin=%d jmax=%d", dev.junk.count.Load(), dev.junk.min.Load(), dev.junk.max.Load())
	}
}

func TestTimerExpiryClearsDurationUnderLockRace(t *testing.T) {
	peer := &Peer{}
	var fired sync.WaitGroup
	timer := peer.NewTimer(func(_ *Peer, _ time.Duration) {})
	defer timer.Del()

	done := make(chan struct{})
	fired.Add(1)
	go func() {
		defer fired.Done()
		for {
			select {
			case <-done:
				return
			default:
				timer.Mod(time.Microsecond)
				_ = timer.IsPending()
			}
		}
	}()
	time.Sleep(25 * time.Millisecond)
	close(done)
	fired.Wait()
	timer.Del()
}

func TestI1ToI5ConcurrentUpdateAndRead(t *testing.T) {
	dev := newTestAwgDevice()
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
				for i := range dev.ipackets {
					if c := dev.ipackets[i].Load(); c != nil {
						buf := make([]byte, c.ObfuscatedLen(0))
						c.Obfuscate(buf, nil)
					}
				}
			}
		}
	}()
	for _, spec := range []string{"<r 16>", "<b 0xabcd>", "<r 32>", ""} {
		if err := dev.IpcSet("i1=" + spec + "\n"); err != nil {
			t.Fatalf("IpcSet i1=%q: %v", spec, err)
		}
	}
	close(done)
	wg.Wait()
	cfg, err := dev.IpcGet()
	if err != nil {
		t.Fatalf("IpcGet: %v", err)
	}
	if strings.Contains(cfg, "i1=") {
		t.Fatalf("i1 not cleared:\n%s", cfg)
	}
}

func TestRoutineEncryptionS4PaddingShiftAndOverflow(t *testing.T) {
	dev := newTestAwgDevice()
	dev.PopulatePools()
	dev.tun.mtu.Store(DefaultMTU)
	dev.queue.encryption = newOutboundQueue()

	key := make([]byte, chacha20poly1305.KeySize)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatal(err)
	}
	kp := &Keypair{send: aead, remoteIndex: 42}
	peer := &Peer{device: dev}

	done := make(chan struct{})
	go func() {
		dev.RoutineEncryption(0)
		close(done)
	}()

	// Case 1: S4 changes from 0 -> 16 while element is queued; payload shifts cleanly.
	payload := []byte("hello-awg-s4-shift")
	elem := dev.NewOutboundElement()
	elem.peer = peer
	elem.keypair = kp
	elem.nonce = 1
	elem.padding = 0
	copy(elem.buffer[MessageTransportHeaderSize:], payload)
	elem.packet = elem.buffer[MessageTransportHeaderSize : MessageTransportHeaderSize+len(payload)]

	dev.paddings.transport.Store(16)
	container := &QueueOutboundElementsContainer{elems: []*QueueOutboundElement{elem}}
	container.Lock()
	dev.queue.encryption.c <- container
	container.Lock()
	container.Unlock()

	if elem.padding != 16 {
		t.Fatalf("elem.padding = %d, want 16", elem.padding)
	}
	if elem.packet == nil {
		t.Fatal("elem.packet unexpectedly nil after valid S4 shift")
	}
	// Decrypt ciphertext at new offset to verify payload integrity.
	var nonce [chacha20poly1305.NonceSize]byte
	nonce[4] = 1
	ciphertext := elem.packet[16+MessageTransportHeaderSize:]
	plain, err := aead.Open(nil, nonce[:], ciphertext, nil)
	if err != nil {
		t.Fatalf("decrypt shifted packet failed: %v", err)
	}
	if !bytes.HasPrefix(plain, payload) {
		t.Fatalf("decrypted payload %q missing prefix %q", plain, payload)
	}
	dev.PutMessageBuffer(elem.buffer)
	dev.PutOutboundElement(elem)

	// Case 2: S4 increases beyond buffer bounds; packet is safely dropped (elem.packet == nil).
	overflowElem := dev.NewOutboundElement()
	overflowElem.peer = peer
	overflowElem.keypair = kp
	overflowElem.nonce = 2
	overflowElem.padding = 0
	overflowElem.packet = overflowElem.buffer[MessageTransportHeaderSize : MessageTransportHeaderSize+100]

	dev.paddings.transport.Store(uint32(len(overflowElem.buffer)))
	container2 := &QueueOutboundElementsContainer{elems: []*QueueOutboundElement{overflowElem}}
	container2.Lock()
	dev.queue.encryption.c <- container2
	container2.Lock()
	container2.Unlock()

	if overflowElem.packet != nil {
		t.Fatalf("expected nil elem.packet on S4 overflow, got len=%d", len(overflowElem.packet))
	}
	dev.PutMessageBuffer(overflowElem.buffer)
	dev.PutOutboundElement(overflowElem)

	close(dev.queue.encryption.c)
	<-done
}
