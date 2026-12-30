package router

import (
	"runtime"
	"strings"

	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/errors"
	xlua "github.com/xtls/xray-core/common/lua"
	"github.com/xtls/xray-core/common/net"
	lua "github.com/yuin/gopher-lua"
)

const (
	luaContextType    = "xray.router.Context"
	luaAttributesType = "xray.router.Attributes"
	luaBalancersKey   = "xray.router.balancers"
)

// RegisterLua makes xray.router available to routing scripts.
func (r *Router) RegisterLua(L *lua.LState) {
	registerLuaContext(L)

	// The balancers of the decision that the state makes (pinBalancers).
	balancers := L.NewUserData()
	balancers.Value = r.balancers.Load()
	L.SetField(L.Get(lua.RegistryIndex), luaBalancersKey, balancers)

	L.PreloadModule("xray.router", func(L *lua.LState) int {
		module := L.CreateTable(0, 7)

		module.RawSetString("NetworkUnknown", lua.LNumber(net.Network_Unknown))
		module.RawSetString("NetworkTCP", lua.LNumber(net.Network_TCP))
		module.RawSetString("NetworkUDP", lua.LNumber(net.Network_UDP))
		module.RawSetString("NetworkUNIX", lua.LNumber(net.Network_UNIX))
		module.RawSetString("LocalOS", lua.LString(runtime.GOOS))

		module.RawSetString("PickOutbound", L.NewFunction(func(L *lua.LState) int {
			tag, ok := L.Get(1).(lua.LString)
			if !ok {
				L.ArgError(1, "balancer tag must be a string")
				return 0
			}
			balancer, found := (*balancers.Value.(*map[string]*Balancer))[string(tag)]
			if !found {
				xlua.PushNil(L)
				xlua.PushError(L, errors.New("balancer ", tag, " not found"))
				return 2
			}
			outboundTag, err := balancer.PickOutbound()
			xlua.PushString(L, outboundTag)
			xlua.PushError(L, err)
			return 2
		}))

		module.RawSetString("FindProcess", L.NewFunction(func(L *lua.LState) int {
			pid, name, path, err := findProcess(checkLuaContext(L), net.FindProcess)
			xlua.PushNumber(L, pid)
			xlua.PushString(L, name)
			xlua.PushString(L, path)
			xlua.PushError(L, err)
			return 4
		}))

		L.Push(module)
		return 1
	})
}

// pinBalancers gives the script the current balancers for one decision, so that
// a reload in between does not mix its picks.
func (r *Router) pinBalancers(L *lua.LState) {
	L.GetField(L.Get(lua.RegistryIndex), luaBalancersKey).(*lua.LUserData).Value = r.balancers.Load()
}

func registerLuaContext(L *lua.LState) {
	pushIPs := xlua.NewReadOnlySlicePusher[net.IP](L)
	attributes := L.NewTypeMetatable(luaAttributesType)
	L.SetField(attributes, "__index", L.NewFunction(func(L *lua.LState) int {
		values := L.CheckUserData(1).Value.(map[string]string)
		key := L.CheckString(2)
		if value, found := values[key]; found {
			xlua.PushString(L, value)
		} else {
			xlua.PushNil(L)
		}
		return 1
	}))
	methods := L.CreateTable(0, 4)
	L.SetFuncs(methods, map[string]lua.LGFunction{
		"GetSourceIPs": func(L *lua.LState) int {
			pushIPs(L, checkLuaContext(L).GetSourceIPs())
			return 1
		},
		"GetTargetIPs": func(L *lua.LState) int {
			pushIPs(L, checkLuaContext(L).GetTargetIPs())
			return 1
		},
		"GetLocalIPs": func(L *lua.LState) int {
			pushIPs(L, checkLuaContext(L).GetLocalIPs())
			return 1
		},
		"GetAttributes": func(L *lua.LState) int {
			values := L.NewUserData()
			values.Value = checkLuaContext(L).GetAttributes()
			L.SetMetatable(values, attributes)
			L.Push(values)
			return 1
		},
	})
	L.SetField(L.NewTypeMetatable(luaContextType), "__index", methods)
}

func checkLuaContext(L *lua.LState) routing.Context {
	ctx, ok := L.CheckUserData(1).Value.(routing.Context)
	if !ok {
		L.ArgError(1, "routing context expected")
	}
	return ctx
}

// scriptContext is the routing context that a script gets. It has the target
// of the decision for good: the outbound writes the address that it dials into
// the connection's, and a script may keep the context (docs/FORK.md).
type scriptContext struct {
	routing.Context
	targetIPs    []net.IP
	targetDomain string
}

func newScriptContext(ctx routing.Context) routing.Context {
	if resolvable, ok := ctx.(*ResolvableContext); ok {
		own := *resolvable
		own.ctx = resolvable.queryContext()
		own.Context = newScriptContext(resolvable.Context)
		return &own
	}
	return &scriptContext{Context: ctx, targetIPs: ctx.GetTargetIPs(), targetDomain: ctx.GetTargetDomain()}
}

func (c *scriptContext) GetTargetIPs() []net.IP  { return c.targetIPs }
func (c *scriptContext) GetTargetDomain() string { return c.targetDomain }

// callLuaRoute runs HandleRoute and leaves (outboundTag, ruleTag, err) on the stack.
func callLuaRoute(L *lua.LState, ctx routing.Context) error {
	fn := L.GetGlobal("HandleRoute")
	if fn.Type() != lua.LTFunction {
		return errors.New("routing script must define HandleRoute(...)")
	}

	value := L.NewUserData()
	value.Value = ctx
	L.SetMetatable(value, L.GetTypeMetatable(luaContextType))

	return L.CallByParam(lua.P{Fn: fn, NRet: 3, Protect: true},
		value,
		lua.LString(ctx.GetInboundTag()),
		lua.LNumber(ctx.GetSourcePort()),
		lua.LNumber(ctx.GetTargetPort()),
		lua.LNumber(ctx.GetLocalPort()),
		lua.LString(strings.ToLower(ctx.GetTargetDomain())),
		lua.LNumber(ctx.GetNetwork()),
		lua.LString(ctx.GetProtocol()),
		lua.LString(ctx.GetUser()),
		lua.LNumber(ctx.GetVlessRoute()),
		lua.LBool(ctx.GetSkipDNSResolve()))
}

// readLuaRouteResult reads (outboundTag, ruleTag, err) from the stack.
func readLuaRouteResult(L *lua.LState) (string, string, error) {
	if err := xlua.ReadError(L.Get(-1), "routing script error must be an error or string"); err != nil {
		return "", "", err
	}

	outboundTag, err := xlua.ReadOptionalString(L.Get(-3), "routing script outboundTag must be a string or nil")
	if err != nil || outboundTag == "" {
		return "", "", err
	}

	ruleTag, err := xlua.ReadOptionalString(L.Get(-2), "routing script ruleTag must be a string")
	if err != nil {
		return "", "", err
	}

	return outboundTag, ruleTag, nil
}

// originalIPTarget returns the original target, as the process lookup needs
// it, of any routing view: the dispatcher's own session context or the
// fork's per-connection context (docs/FORK.md). A domain target has none.
func originalIPTarget(ctx routing.Context) (string, uint16) {
	if resolved, ok := ctx.(*ResolvableContext); ok {
		ctx = resolved.Context
	}
	if script, ok := ctx.(*scriptContext); ok {
		ctx = script.Context
	}
	withOriginal, ok := ctx.(interface{ GetOriginalTarget() net.Destination })
	if !ok {
		return "", 0
	}
	dst := withOriginal.GetOriginalTarget()
	if dst.Address == nil || !dst.Address.Family().IsIP() {
		return "", 0
	}
	return dst.Address.IP().String(), uint16(dst.Port)
}

type processFinder func(string, string, uint16, string, uint16) (int, string, string, error)

func findProcess(ctx routing.Context, finder processFinder) (int, string, string, error) {
	sources := ctx.GetSourceIPs()
	if len(sources) == 0 {
		return 0, "", "", errors.New("process lookup requires a source IP")
	}
	var network string
	switch ctx.GetNetwork() {
	case net.Network_TCP:
		network = "tcp"
	case net.Network_UDP:
		network = "udp"
	default:
		return 0, "", "", errors.New("process lookup requires TCP or UDP")
	}
	targetIP, targetPort := originalIPTarget(ctx)
	return finder(network, sources[0].String(), uint16(ctx.GetSourcePort()), targetIP, targetPort)
}
