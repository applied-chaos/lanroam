package daemon

import (
	"fmt"
	"net"
	"sync"
	"time"
)

// gateListener drops connections from disallowed peers, and those over the caps, before any HTTP parsing.
type gateListener struct {
	net.Listener
	d      *Daemon
	mu     sync.Mutex
	total  int
	perUID map[string]int
	// vetting counts connections waiting for the group lookup, by caller and in all.
	vetting      map[string]int
	vettingTotal int
	// denying bounds the connections being answered with a refusal.
	denying chan struct{}

	admitted chan net.Conn
	errs     chan error
	closed   chan struct{}
	once     sync.Once
}

// A lookup can hang for as long as a directory server is out of reach, so it must not hold up other callers.
const (
	maxVetting          = 64
	maxVettingPerCaller = 8
)

func newGate(ln net.Listener, d *Daemon) *gateListener {
	l := &gateListener{
		Listener: ln, d: d, perUID: map[string]int{}, vetting: map[string]int{}, denying: make(chan struct{}, maxDenying),
		admitted: make(chan net.Conn), errs: make(chan error), closed: make(chan struct{}),
	}
	go l.vetAll()
	return l
}

type gatedConn struct {
	net.Conn
	once sync.Once
	free func()
}

func (c *gatedConn) Close() error {
	c.once.Do(c.free)
	return c.Conn.Close()
}

func (l *gateListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.admitted:
		return c, nil
	case err := <-l.errs:
		return nil, err
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *gateListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return l.Listener.Close()
}

func (l *gateListener) vetAll() {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			select {
			case l.errs <- err: // the server decides whether to try again
				continue
			case <-l.closed:
				return
			}
		}
		cred, err := l.d.cfg.Cred(c)
		if err != nil || !l.beginVetting(cred.key()) {
			_ = c.Close()
			continue
		}
		go l.vet(c, cred)
	}
}

func (l *gateListener) vet(c net.Conn, cred Cred) {
	allowed := l.d.cfg.Allowed(cred)
	l.endVetting(cred.key())
	if !allowed {
		l.deny(c)
		return
	}
	if !l.take(cred.key()) {
		_ = c.Close()
		return
	}
	g := &gatedConn{Conn: c, free: func() { l.release(cred.key()) }}
	select {
	case l.admitted <- g:
	case <-l.closed:
		_ = g.Close()
	}
}

func (l *gateListener) beginVetting(uid string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.vettingTotal >= maxVetting || l.vetting[uid] >= maxVettingPerCaller {
		return false
	}
	l.vettingTotal++
	l.vetting[uid]++
	return true
}

func (l *gateListener) endVetting(uid string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.vettingTotal--
	if l.vetting[uid]--; l.vetting[uid] == 0 {
		delete(l.vetting, uid)
	}
}

const (
	denyBody    = `{"error":"permission denied: ` + denyHint + `"}`
	maxDenying  = 16
	denyTimeout = time.Second
)

// deny tells a peer outside the group why, without parsing its request. Peers beyond maxDenying are just closed.
func (l *gateListener) deny(c net.Conn) {
	select {
	case l.denying <- struct{}{}:
	default:
		_ = c.Close()
		return
	}
	go func() {
		defer func() { <-l.denying }()
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(denyTimeout))
		// Answering before the request arrives makes Go clients drop it as an unsolicited response.
		if _, err := c.Read(make([]byte, 4096)); err != nil {
			return
		}
		_, _ = fmt.Fprintf(c, "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(denyBody), denyBody)
	}()
}

func (l *gateListener) take(uid string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= l.d.cfg.MaxConns || l.perUID[uid] >= l.d.cfg.MaxConnsPerUID {
		return false
	}
	l.total++
	l.perUID[uid]++
	return true
}

func (l *gateListener) release(uid string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.perUID[uid]--; l.perUID[uid] == 0 {
		delete(l.perUID, uid)
	}
}
