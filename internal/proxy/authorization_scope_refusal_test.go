package proxy

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/13rac1/teep/internal/provider"
	"github.com/13rac1/teep/internal/provider/neardirect"
)

func TestProviderForRouteRefusesUnscopedAttester(t *testing.T) {
	route, err := provider.NewResolvedRoute("https://a.near.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	other, err := provider.NewResolvedRoute("https://b.near.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	dynamic := &provider.Provider{Name: "p", UsesTLSBinding: true, Attester: emptyAuthorizationAttester{},
		ResolveRoute: func(context.Context, string) (provider.ResolvedRoute, error) { return route, nil }}
	if _, err := providerForRoute(dynamic, route); err == nil || !strings.Contains(err.Error(), "no route-aware attester") {
		t.Fatalf("dynamic provider error = %v", err)
	}
	static := &provider.Provider{Name: "p", UsesTLSBinding: true, Attester: emptyAuthorizationAttester{}, StaticRoute: route}
	if _, err := providerForRoute(static, other); err == nil || !strings.Contains(err.Error(), "static attester authority differs") {
		t.Fatalf("static provider error = %v", err)
	}
	scoped, err := providerForRoute(static, route)
	if err != nil || scoped.StaticRoute != route || scoped == static {
		t.Fatalf("scoped provider = %v, %v; want a copy with the route", scoped, err)
	}
	// An attester that can scope to a route refuses a route that is not resolved.
	routed := &provider.Provider{Name: "p", UsesTLSBinding: true, Attester: neardirect.NewAttester(route.BaseURL(), "test")}
	if _, err := providerForRoute(routed, provider.ResolvedRoute{}); err == nil || !strings.Contains(err.Error(), "requires a resolved route") {
		t.Fatalf("unresolved route error = %v", err)
	}
}

func TestLoadAuthorizationRefusesMismatchedKeyAndUnscopedProvider(t *testing.T) {
	server := newTLSBindingTestServerHandle()
	server.authorizations = newAuthorizationStore(10, 2, time.Second)
	defer server.Close()
	route, err := provider.NewResolvedRoute("https://a.near.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	other, err := provider.NewResolvedRoute("https://b.near.ai", "")
	if err != nil {
		t.Fatal(err)
	}
	prov := &provider.Provider{Name: "p", UsesTLSBinding: true, Attester: emptyAuthorizationAttester{},
		ResolveRoute: func(context.Context, string) (provider.ResolvedRoute, error) { return route, nil }}
	foreignKey, err := other.AuthorizationKey(prov, "model")
	if err != nil {
		t.Fatal(err)
	}

	value, report, err := server.loadAuthorization(context.Background(), prov, route, foreignKey)
	if err == nil || !strings.Contains(err.Error(), "authorization route and key differ") || value != nil || report != nil {
		t.Fatalf("mismatched key: %v, %v, %v", value, report, err)
	}

	key, err := route.AuthorizationKey(prov, "model")
	if err != nil {
		t.Fatal(err)
	}
	value, report, err = server.loadAuthorization(context.Background(), prov, route, key)
	if err == nil || !strings.Contains(err.Error(), "no route-aware attester") || value != nil || report != nil {
		t.Fatalf("unscoped dynamic provider: %v, %v, %v", value, report, err)
	}
	if got := len(server.authorizations.snapshots()); got != 0 {
		t.Fatalf("%d authorizations published after a refused load", got)
	}
}
