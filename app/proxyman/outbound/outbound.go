package outbound

import (
	"context"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
)

// Manager is to manage all outbound handlers.
type Manager struct {
	access           sync.RWMutex
	defaultHandler   outbound.Handler
	taggedHandler    map[string]outbound.Handler
	untaggedHandlers []outbound.Handler
	running          bool
	tagsCache        atomic.Pointer[sync.Map]
	lookup           atomic.Pointer[handlerSnapshot]
}

type handlerSnapshot struct {
	defaultHandler outbound.Handler
	taggedHandler  map[string]outbound.Handler
}

// New creates a new Manager.
func New(ctx context.Context, config *proxyman.OutboundConfig) (*Manager, error) {
	m := &Manager{taggedHandler: make(map[string]outbound.Handler)}
	m.tagsCache.Store(&sync.Map{})
	m.publishSnapshotLocked()
	return m, nil
}

func (m *Manager) publishSnapshotLocked() {
	taggedHandler := make(map[string]outbound.Handler, len(m.taggedHandler))
	for tag, handler := range m.taggedHandler {
		taggedHandler[tag] = handler
	}
	m.lookup.Store(&handlerSnapshot{
		defaultHandler: m.defaultHandler,
		taggedHandler:  taggedHandler,
	})
}

// Start implements common.Runnable
func (m *Manager) Start() error {
	m.access.Lock()
	defer m.access.Unlock()

	m.running = true

	for _, h := range m.taggedHandler {
		if err := h.Start(); err != nil {
			return err
		}
	}

	for _, h := range m.untaggedHandlers {
		if err := h.Start(); err != nil {
			return err
		}
	}

	return nil
}

// Close implements common.Closable.
func (m *Manager) Close() error {
	m.access.Lock()
	defer m.access.Unlock()

	m.running = false

	var errs []error
	for _, h := range m.taggedHandler {
		errs = append(errs, h.Close())
	}

	for _, h := range m.untaggedHandlers {
		errs = append(errs, h.Close())
	}

	return errors.Combine(errs...)
}

func (m *Manager) GetDefaultHandler() outbound.Handler {
	snapshot := m.lookup.Load()
	if snapshot == nil {
		return nil
	}
	return snapshot.defaultHandler
}

func (m *Manager) GetHandler(tag string) outbound.Handler {
	snapshot := m.lookup.Load()
	if snapshot == nil {
		return nil
	}
	return snapshot.taggedHandler[tag]
}

func (m *Manager) AddHandler(ctx context.Context, handler outbound.Handler) error {
	m.access.Lock()
	defer m.access.Unlock()
	defer m.publishSnapshotLocked()

	tag := handler.Tag()
	if tag != "" && m.taggedHandler[tag] != nil {
		return errors.New("existing tag found: " + tag)
	}
	// The instance that owns the manager cancels ctx before it closes the
	// manager, so no handler joins a closed one.
	if err := ctx.Err(); err != nil {
		return errors.New("failed to add handler ", tag).Base(err)
	}
	if m.running {
		if err := handler.Start(); err != nil {
			return err
		}
	}
	m.tagsCache.Store(&sync.Map{})
	if m.defaultHandler == nil {
		m.defaultHandler = handler
	}
	if tag != "" {
		m.taggedHandler[tag] = handler
	} else {
		m.untaggedHandlers = append(m.untaggedHandlers, handler)
	}

	return nil
}

func (m *Manager) RemoveHandler(ctx context.Context, tag string) error {
	if tag == "" {
		return common.ErrNoClue
	}
	m.access.Lock()
	handler := m.taggedHandler[tag]
	m.removeHandler(tag)
	m.access.Unlock()
	// Close outside the lock, so that selecting other handlers isn't blocked meanwhile.
	if handler != nil {
		return handler.Close()
	}
	return nil
}

// RemoveHandlerIfCurrent removes a dynamic outbound only if its tag still belongs to it.
func (m *Manager) RemoveHandlerIfCurrent(handler outbound.Handler) {
	tag := handler.Tag()
	m.access.Lock()
	defer m.access.Unlock()
	if m.taggedHandler[tag] == handler {
		m.removeHandler(tag)
	}
}

func (m *Manager) removeHandler(tag string) {
	m.tagsCache.Store(&sync.Map{})
	delete(m.taggedHandler, tag)
	if m.defaultHandler != nil && m.defaultHandler.Tag() == tag {
		m.defaultHandler = nil
	}
	m.publishSnapshotLocked()
}

func (m *Manager) ListHandlers(ctx context.Context) []outbound.Handler {
	m.access.RLock()
	defer m.access.RUnlock()

	response := make([]outbound.Handler, len(m.untaggedHandlers))
	copy(response, m.untaggedHandlers)

	for _, v := range m.taggedHandler {
		response = append(response, v)
	}

	return response
}

// Select implements outbound.Manager.
func (m *Manager) Select(selectors []string) []string {
	key := strings.Join(selectors, ",")
	if cache := m.tagsCache.Load(); cache != nil {
		if tags, ok := cache.Load(key); ok {
			return tags.([]string)
		}
	}

	m.access.RLock()
	defer m.access.RUnlock()
	cache := m.tagsCache.Load()
	if cache != nil {
		if tags, ok := cache.Load(key); ok {
			return tags.([]string)
		}
	}

	tags := make([]string, 0, len(selectors))

	for tag := range m.taggedHandler {
		for _, selector := range selectors {
			if strings.HasPrefix(tag, selector) {
				tags = append(tags, tag)
				break
			}
		}
	}

	sort.Strings(tags)
	if cache != nil {
		cache.Store(key, tags)
	}

	return tags
}
