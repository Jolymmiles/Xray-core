package outbound_test

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/core/runtime"
)

// runtimeContext returns the context of a runtime instance with pm, which
// the proxies a handler builds read in their constructors.
func runtimeContext(t testing.TB, pm *policy.Instance) context.Context {
	t.Helper()
	instance := runtime.NewInstance(context.Background())
	instance.Policy = pm
	t.Cleanup(func() { _ = instance.Close() })
	return instance.Ctx
}
