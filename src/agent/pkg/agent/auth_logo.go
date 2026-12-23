package agent

import "net/http"

// The login page of the authentication service references its logo with an
// issuer-path relative URL (frontend.logoURL in dex.yaml), so the browser
// loads it from the address it reached this agent on. Dex serves no asset, so
// this exact route, registered before the authentication reverse proxy, hands
// the request to the daemon's public /appmesh/logo.svg route, the engine's
// single copy of the asset.
// The page favicon is hardcoded by Dex to <issuer-path>/theme/favicon.png; the
// same claim-and-redirect hands it to the daemon's /appmesh/favicon.png asset.
func RegisterAuthLogoRoutes(router *http.ServeMux, authPath string) {
	router.HandleFunc(authPath+"/logo.svg", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/appmesh/logo.svg", http.StatusMovedPermanently)
	})
	router.HandleFunc(authPath+"/theme/favicon.png", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/appmesh/favicon.png", http.StatusMovedPermanently)
	})
}
