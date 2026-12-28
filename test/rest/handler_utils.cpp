// test/rest/handler_utils.cpp
// HandlerUtils route hardening and namespace gates: the pure boundary cases.
// The Security instance stays uninitialized in this binary; every path that
// must not reach it is exercised, and the denial path relies on
// principalHasPermission swallowing the failed lookup.
#include "../../src/common/Utility.h"
#include "../../src/daemon/rest/HandlerUtils.h"
#include "../../src/daemon/security/Security.h"
#include <catch.hpp>

#include <stdexcept>
#include <string>

TEST_CASE("hasUnsafeRouteChars rejects delimiters, dot segments and control characters", "[rest][hardening]")
{
	// Unsafe shapes.
	CHECK(hasUnsafeRouteChars(""));
	CHECK(hasUnsafeRouteChars("."));
	CHECK(hasUnsafeRouteChars(".."));
	CHECK(hasUnsafeRouteChars("a/b"));
	CHECK(hasUnsafeRouteChars("/"));
	CHECK(hasUnsafeRouteChars("a\\b"));
	CHECK(hasUnsafeRouteChars("a?b"));
	CHECK(hasUnsafeRouteChars("a#b"));
	CHECK(hasUnsafeRouteChars("a%20b"));
	CHECK(hasUnsafeRouteChars("%"));
	CHECK(hasUnsafeRouteChars("a*b")); // the pre-split route regex excluded '*' from params
	CHECK(hasUnsafeRouteChars(std::string("a\0b", 3)));
	CHECK(hasUnsafeRouteChars("a\x01" "b"));
	CHECK(hasUnsafeRouteChars("a\x1f" "b"));
	CHECK(hasUnsafeRouteChars("a\x7f" "b"));
	CHECK(hasUnsafeRouteChars("line\nbreak"));
	CHECK(hasUnsafeRouteChars("\t"));

	// Safe shapes, including the boundary cases the stricter
	// requireSafeRouteSegment handles separately.
	CHECK_FALSE(hasUnsafeRouteChars("my-app_1.2"));
	CHECK_FALSE(hasUnsafeRouteChars("a..b")); // only exact "." / ".." segments are unsafe
	CHECK_FALSE(hasUnsafeRouteChars("name with space"));
	CHECK_FALSE(hasUnsafeRouteChars("\xc3\xa9")); // non-ASCII UTF-8 passes
	CHECK_FALSE(hasUnsafeRouteChars("{app}"));
}

TEST_CASE("requireSafeRouteSegment rejects embedded dot-dot and unsafe characters", "[rest][hardening]")
{
	REQUIRE_NOTHROW(requireSafeRouteSegment("ok", "app name"));
	REQUIRE_NOTHROW(requireSafeRouteSegment("my-app_1.2", "app name"));

	// Stricter than hasUnsafeRouteChars: a ".." substring anywhere is rejected.
	REQUIRE_THROWS_WITH(requireSafeRouteSegment("a..b", "app name"), "invalid app name");
	REQUIRE_THROWS_WITH(requireSafeRouteSegment("..", "app name"), "invalid app name");
	REQUIRE_THROWS_WITH(requireSafeRouteSegment("", "app name"), "invalid app name");
	REQUIRE_THROWS_WITH(requireSafeRouteSegment("a/b", "role name"), "invalid role name");
	REQUIRE_THROWS_AS(requireSafeRouteSegment("a..b", "role name"), std::invalid_argument);
}

TEST_CASE("isBuiltinNamespace recognizes exactly the two built-in namespaces", "[rest][hardening]")
{
	CHECK(isBuiltinNamespace("default"));
	CHECK(isBuiltinNamespace("system"));
	CHECK_FALSE(isBuiltinNamespace("Default")); // case-sensitive
	CHECK_FALSE(isBuiltinNamespace("system "));
	CHECK_FALSE(isBuiltinNamespace(""));
	CHECK_FALSE(isBuiltinNamespace("team-a"));
}

TEST_CASE("requireNamespaceExists accepts the built-ins without touching the tenancy store", "[rest][hardening]")
{
	REQUIRE_NOTHROW(requireNamespaceExists("default"));
	REQUIRE_NOTHROW(requireNamespaceExists("system"));

	// Invalid names are a client fault (400 through the router).
	REQUIRE_THROWS_WITH(requireNamespaceExists("Invalid_Name"), "invalid namespace name: Invalid_Name");
	REQUIRE_THROWS_AS(requireNamespaceExists("-leading-dash"), std::invalid_argument);
	REQUIRE_THROWS_AS(requireNamespaceExists("trailing-dash-"), std::invalid_argument);
	REQUIRE_THROWS_AS(requireNamespaceExists(std::string(64, 'a')), std::invalid_argument); // DNS label limit
	REQUIRE_THROWS_AS(requireNamespaceExists(""), std::invalid_argument);
}

TEST_CASE("system namespace gates early-return for other namespaces", "[rest][hardening]")
{
	// No Security instance is initialized in this binary; the non-system path
	// must not reach it.
	REQUIRE_NOTHROW(requireSystemNamespaceAdmin("oidc:anyone", "team-a", "delete"));
	REQUIRE_NOTHROW(requireSystemNamespaceReadAccess("oidc:anyone", "default"));
}

TEST_CASE("system namespace gates deny when no permission store answers", "[rest][hardening]")
{
	// Security is uninitialized here: principalHasPermission swallows the
	// failed lookup and reports "no permission", so the gates deny.
	REQUIRE_THROWS_WITH(requireSystemNamespaceAdmin("oidc:anyone", "system", "delete"),
						"system namespace delete requires policy-set or namespace-set permission");
	REQUIRE_THROWS_WITH(requireSystemNamespaceReadAccess("oidc:anyone", "system"),
						"system namespace access requires app-manage-all permission");
}

TEST_CASE("Docker-scoped principals cannot register, run, or start native applications", "[rest][docker]")
{
	// A docker-operator role carries app-reg/app-control plus docker-image-*.
	// Without this guard, its token holder can register a native command app and
	// run arbitrary code inside the agent container, where docker.sock and
	// work/auth are reachable. It must stay limited to applications with
	// docker_image.
	const std::set<std::string> dockerOperator = {PERMISSION_KEY_app_reg, PERMISSION_KEY_app_control,
												 PERMISSION_KEY_docker_image_view, PERMISSION_KEY_docker_image_pull};
	REQUIRE(isDockerScopedPrincipal(dockerOperator));
	REQUIRE_THROWS_WITH(requireContainerAppForDockerScope(dockerOperator, false, "register"),
						"Docker-scoped principals may only register applications with docker_image");
	REQUIRE_THROWS_WITH(requireContainerAppForDockerScope(dockerOperator, false, "run"),
						"Docker-scoped principals may only run applications with docker_image");
	REQUIRE_THROWS_WITH(requireContainerAppForDockerScope(dockerOperator, false, "start"),
						"Docker-scoped principals may only start applications with docker_image");
	REQUIRE_NOTHROW(requireContainerAppForDockerScope(dockerOperator, true, "register"));

	// A single docker-image permission is enough to mark the principal scope.
	REQUIRE(isDockerScopedPrincipal({PERMISSION_KEY_docker_image_delete}));
	REQUIRE_THROWS_AS(requireContainerAppForDockerScope({PERMISSION_KEY_docker_image_delete}, false, "register"),
					  AuthorizationException);

	// app-manage-all principals keep full control of native applications.
	const std::set<std::string> fullAdmin = {PERMISSION_KEY_docker_image_view, PERMISSION_KEY_app_manage_all};
	REQUIRE_FALSE(isDockerScopedPrincipal(fullAdmin));
	REQUIRE_NOTHROW(requireContainerAppForDockerScope(fullAdmin, false, "register"));

	// Principals without Docker image permissions (workflow-runner, appmesh-agent)
	// are not subject to the Docker scope.
	const std::set<std::string> workflowRunner = {PERMISSION_KEY_app_reg, PERMISSION_KEY_run_app_async};
	REQUIRE_FALSE(isDockerScopedPrincipal(workflowRunner));
	REQUIRE_NOTHROW(requireContainerAppForDockerScope(workflowRunner, false, "run"));
	REQUIRE_FALSE(isDockerScopedPrincipal({}));
}
