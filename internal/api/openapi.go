package api

import (
	"net/http"
	"regexp"
	"sort"
	"strings"
)

type routeInfo struct{ pattern, level string }

var pathParam = regexp.MustCompile(`\{([a-z_]+)\}`)

var levelText = map[string]string{
	"read": "Any signed-in account or API key.", "write": "Operator or administrator.", "admin": "Administrator.",
	"federation": "Federation-wide administrator.",
}

// summary words an operation from its method and path, e.g.
// "GET /api/v1/subscribers/{imsi}/events" reads "Get subscriber events".
func summary(method, path string) string {
	var words []string
	segs := strings.Split(strings.TrimPrefix(path, "/api/v1/"), "/")
	item := strings.HasSuffix(path, "}")
	for i, s := range segs {
		if strings.HasPrefix(s, "{") {
			if i > 0 && len(words) > 0 {
				words[len(words)-1] = strings.TrimSuffix(words[len(words)-1], "s")
			}
			continue
		}
		words = append(words, strings.ReplaceAll(s, "-", " "))
	}
	obj := strings.Join(words, " ")
	switch method {
	case "GET":
		if item || strings.Contains(obj, "state") || strings.Contains(obj, "usage") {
			return "Get " + obj
		}
		return "List " + obj
	case "POST":
		if len(segs) > 2 && !strings.HasPrefix(segs[len(segs)-1], "{") {
			return "Run " + obj
		}
		return "Create " + obj
	case "PUT":
		return "Replace " + obj
	case "DELETE":
		return "Delete " + obj
	}
	return method + " " + obj
}

// openAPI serves an OpenAPI 3.1 description of the REST API, generated
// from the registered routes so it cannot drift from the server.
func (s *Server) openAPI(w http.ResponseWriter, r *http.Request) {
	paths := map[string]map[string]any{}
	routes := append([]routeInfo{{"POST /api/v1/auth/login", "public"}, {"POST /api/v1/auth/logout", "public"}}, s.routeTable...)
	for _, rt := range routes {
		method, path, ok := strings.Cut(rt.pattern, " ")
		if !ok {
			continue
		}
		op := map[string]any{
			"summary":     summary(method, path),
			"operationId": strings.ToLower(method) + strings.NewReplacer("/api/v1", "", "/", "_", "{", "", "}", "", "-", "_").Replace(path),
			"tags":        []string{strings.Split(strings.TrimPrefix(path, "/api/v1/"), "/")[0]},
			"responses": map[string]any{
				"200": map[string]any{"description": "Success", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object"}}}},
				"401": map[string]any{"description": "Authentication required"}, "403": map[string]any{"description": "Not permitted for this account or member"},
				"404": map[string]any{"description": "Not found"}, "422": map[string]any{"description": "Validation failed; problems lists each issue"},
			},
		}
		if t, ok := levelText[rt.level]; ok {
			op["description"] = "Requires: " + t
			op["x-hyperion-permission"] = rt.level
		} else {
			op["security"] = []any{}
		}
		var params []map[string]any
		for _, m := range pathParam.FindAllStringSubmatch(path, -1) {
			params = append(params, map[string]any{"name": m[1], "in": "path", "required": true, "schema": map[string]string{"type": "string"}})
		}
		if len(params) > 0 {
			op["parameters"] = params
		}
		if method == "POST" || method == "PUT" {
			op["requestBody"] = map[string]any{"content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object"}}}}
		}
		if paths[path] == nil {
			paths[path] = map[string]any{}
		}
		paths[path][strings.ToLower(method)] = op
	}
	var tags []string
	seen := map[string]bool{}
	for p := range paths {
		t := strings.Split(strings.TrimPrefix(p, "/api/v1/"), "/")[0]
		if !seen[t] {
			seen[t] = true
			tags = append(tags, t)
		}
	}
	sort.Strings(tags)
	var tagList []map[string]string
	for _, t := range tags {
		tagList = append(tagList, map[string]string{"name": t})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{"title": "Hyperion HSS API", "version": s.c.Version,
			"description": "Provisioning and operations API of Hyperion HSS. State-changing requests made with a session cookie must also send X-HSS-CSRF: 1."},
		"servers": []map[string]string{{"url": "/"}},
		"tags":    tagList,
		"paths":   paths,
		"components": map[string]any{"securitySchemes": map[string]any{
			"apiKey":  map[string]any{"type": "http", "scheme": "bearer", "description": "API key created under Admin, sent as Authorization: Bearer hyp_..."},
			"session": map[string]any{"type": "apiKey", "in": "cookie", "name": cookieName},
		}},
		"security": []map[string][]string{{"apiKey": {}}, {"session": {}}},
	})
}
