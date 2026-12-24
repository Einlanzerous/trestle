package config

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

const goodHash = "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"

// setEnv clears every TRESTLE_ variable config.go reads, then applies kv.
func setEnv(t *testing.T, kv map[string]string) {
	t.Helper()
	src, err := os.ReadFile("config.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range regexp.MustCompile(`os\.Getenv\("(TRESTLE_[A-Z_]+)"\)`).FindAllStringSubmatch(string(src), -1) {
		t.Setenv(m[1], "")
	}
	for k, v := range kv {
		t.Setenv(k, v)
	}
}

func required() map[string]string {
	return map[string]string{
		"TRESTLE_DATA_DIR":        "/data",
		"TRESTLE_PUBLIC_BASE_URL": "https://media.example.test",
		"TRESTLE_TOKENS":          "agent=" + goodHash,
	}
}

func TestLoadDefaults(t *testing.T) {
	setEnv(t, required())
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Addr != ":4014" || c.MaxImageBytes != 10<<20 || c.MaxVideoBytes != 100<<20 ||
		c.QuotaBytesPerToken != 2<<30 || c.SweepInterval != time.Hour || c.ShutdownGrace != 20*time.Second ||
		c.LogFormat != "json" || len(c.Tokens) != 1 || c.Tokens[0].Name != "agent" {
		t.Fatalf("defaults = %+v", c)
	}
}

func TestLoadRefusalsNameTheVariable(t *testing.T) {
	for variable, value := range map[string]string{
		"TRESTLE_DATA_DIR":              "",
		"TRESTLE_PUBLIC_BASE_URL":       "https://media.example.test/",
		"TRESTLE_TOKENS":                "agent=nothex",
		"TRESTLE_PORT":                  "99999",
		"TRESTLE_MAX_IMAGE_BYTES":       "0",
		"TRESTLE_MAX_VIDEO_BYTES":       "lots",
		"TRESTLE_QUOTA_BYTES_PER_TOKEN": "-1",
		"TRESTLE_SWEEP_INTERVAL":        "hourly",
		"TRESTLE_SHUTDOWN_GRACE":        "0s",
		"TRESTLE_LOG_LEVEL":             "loud",
		"TRESTLE_LOG_FORMAT":            "xml",
	} {
		t.Run(variable, func(t *testing.T) {
			env := required()
			env[variable] = value
			setEnv(t, env)
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), variable) {
				t.Fatalf("Load() = %v, want an error naming %s", err, variable)
			}
		})
	}
}

// A value near MaxInt64 would wrap the API's cap-plus-headroom sum negative
// and refuse every upload, so each byte count is bounded.
func TestByteCountsAreBounded(t *testing.T) {
	for _, variable := range []string{"TRESTLE_MAX_IMAGE_BYTES", "TRESTLE_MAX_VIDEO_BYTES", "TRESTLE_QUOTA_BYTES_PER_TOKEN"} {
		t.Run(variable, func(t *testing.T) {
			env := required()
			env[variable] = "9223372036854775000"
			setEnv(t, env)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), variable) {
				t.Fatalf("Load() = %v, want an error naming %s", err, variable)
			}
			env[variable] = "1099511627776"
			setEnv(t, env)
			if _, err := Load(); err != nil {
				t.Fatalf("1 TiB refused: %v", err)
			}
		})
	}
}

func TestPublicBaseURL(t *testing.T) {
	for _, bad := range []string{"media.example.test", "ftp://x", "https://x/path", "https://x?q=1", "https://"} {
		if _, err := parseBaseURL(bad); err == nil {
			t.Errorf("parseBaseURL(%q) accepted", bad)
		}
	}
	if got, err := parseBaseURL("http://127.0.0.1:4014"); err != nil || got != "http://127.0.0.1:4014" {
		t.Errorf("good URL = %q, %v", got, err)
	}
}

func TestParseTokens(t *testing.T) {
	other := strings.Repeat("a", 64)
	toks, err := ParseTokens(" a=" + goodHash + " , b.c-d_e=" + other)
	if err != nil || len(toks) != 2 || toks[1].Name != "b.c-d_e" {
		t.Fatalf("ParseTokens = %+v, %v", toks, err)
	}
	for _, bad := range []string{
		"a=" + goodHash + ",a=" + other, // duplicate name
		"a=" + goodHash + ",b=" + goodHash,
		"=" + goodHash,
		"a b=" + goodHash,
		"a=" + goodHash[:10],
		goodHash,
	} {
		_, err := ParseTokens(bad)
		if err == nil {
			t.Errorf("ParseTokens(%q) accepted", bad)
			continue
		}
		if strings.Contains(err.Error(), goodHash) {
			t.Errorf("ParseTokens error echoes a hash: %v", err)
		}
	}
}

func TestPublicServeSwitch(t *testing.T) {
	for _, v := range []string{"", "true", "TRUE", "1", " t "} {
		env := required()
		env["TRESTLE_PUBLIC_SERVE"] = v
		setEnv(t, env)
		c, err := Load()
		if err != nil || c.Private || c.PublicBaseURL != "https://media.example.test" {
			t.Errorf("TRESTLE_PUBLIC_SERVE=%q: %+v, %v; want public", v, c, err)
		}
	}

	// Private: the base URL is not required, and is refused if present.
	for _, v := range []string{"false", "0", "F"} {
		env := required()
		delete(env, "TRESTLE_PUBLIC_BASE_URL")
		env["TRESTLE_PUBLIC_SERVE"] = v
		setEnv(t, env)
		c, err := Load()
		if err != nil || !c.Private || c.PublicBaseURL != "" {
			t.Errorf("TRESTLE_PUBLIC_SERVE=%q: %+v, %v; want private", v, c, err)
		}
	}
	env := required()
	env["TRESTLE_PUBLIC_SERVE"] = "false"
	setEnv(t, env)
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "TRESTLE_PUBLIC_BASE_URL") || !strings.Contains(err.Error(), "TRESTLE_PUBLIC_SERVE") {
		t.Errorf("private with a base URL: %v, want a refusal naming both variables", err)
	}

	// Public still requires it.
	env = required()
	delete(env, "TRESTLE_PUBLIC_BASE_URL")
	setEnv(t, env)
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "TRESTLE_PUBLIC_BASE_URL") {
		t.Errorf("public without a base URL: %v", err)
	}
}

func TestPublicServeBadValueRefusesBoot(t *testing.T) {
	for _, v := range []string{"yes", "off", "private", "2"} {
		env := required()
		env["TRESTLE_PUBLIC_SERVE"] = v
		setEnv(t, env)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "TRESTLE_PUBLIC_SERVE") {
			t.Errorf("TRESTLE_PUBLIC_SERVE=%q: %v, want a refusal naming the variable", v, err)
		}
	}
}

func TestAllowedTypes(t *testing.T) {
	setEnv(t, required())
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.AllowedTypes.Names() != "png, jpeg, webp, gif, svg, mp4, webm" {
		t.Fatalf("default allowed types = %s", c.AllowedTypes.Names())
	}

	env := required()
	env["TRESTLE_ALLOWED_TYPES"] = "image/jpeg,image/heic,image/heif,image/avif,video/quicktime,video/mp4"
	setEnv(t, env)
	if c, err = Load(); err != nil || c.AllowedTypes.Names() != "jpeg, mp4, heic, heif, avif, quicktime" {
		t.Fatalf("opt-in = %v, %v", c.AllowedTypes.MIMEs(), err)
	}

	env = required()
	env["TRESTLE_ALLOWED_TYPES"] = "video/quicktime,video/3gpp,video/3gpp2"
	setEnv(t, env)
	if c, err = Load(); err != nil || c.AllowedTypes.Names() != "quicktime, 3gpp, 3gpp2" {
		t.Fatalf("3gpp opt-in = %v, %v", c.AllowedTypes.MIMEs(), err)
	}

	for _, bad := range []string{"image/x-canon-cr2", "image/png,,image/gif", "heic", ",", "video/3gp", "video/x-3gpp"} {
		env := required()
		env["TRESTLE_ALLOWED_TYPES"] = bad
		setEnv(t, env)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "TRESTLE_ALLOWED_TYPES") {
			t.Errorf("TRESTLE_ALLOWED_TYPES=%q: %v, want a refusal naming the variable", bad, err)
		}
	}
}

func TestTokenQuotas(t *testing.T) {
	two := "agent=" + goodHash + ",derivs=" + strings.Repeat("ab", 32)
	env := required()
	env["TRESTLE_TOKENS"] = two
	env["TRESTLE_QUOTA_BYTES_PER_TOKEN"] = "1000"
	env["TRESTLE_QUOTA_BYTES_BY_TOKEN"] = " agent=5000 , derivs=300 "
	setEnv(t, env)
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.QuotaBytesByToken) != 2 || c.QuotaBytesByToken["agent"] != 5000 || c.QuotaBytesByToken["derivs"] != 300 || c.QuotaBytesPerToken != 1000 {
		t.Fatalf("quotas = %v, per token %d", c.QuotaBytesByToken, c.QuotaBytesPerToken)
	}

	// A partial list: the unnamed token falls back.
	env["TRESTLE_QUOTA_BYTES_BY_TOKEN"] = "derivs=300"
	setEnv(t, env)
	if c, err = Load(); err != nil || len(c.QuotaBytesByToken) != 1 || c.QuotaBytesByToken["derivs"] != 300 || c.QuotaBytesPerToken != 1000 {
		t.Fatalf("partial: %v %+v", err, c.QuotaBytesByToken)
	}
}

// Unset (or blank) leaves today's behaviour: one quota for every token.
func TestTokenQuotasUnsetChangesNothing(t *testing.T) {
	for _, v := range []string{"", "  "} {
		env := required()
		env["TRESTLE_QUOTA_BYTES_BY_TOKEN"] = v
		setEnv(t, env)
		c, err := Load()
		if err != nil || c.QuotaBytesByToken != nil || c.QuotaBytesPerToken != 2<<30 {
			t.Fatalf("%q: %v %+v", v, err, c)
		}
	}
}

func TestTokenQuotasRefusals(t *testing.T) {
	for name, value := range map[string]string{
		"unknown name":   "ghost=100",
		"duplicate":      "agent=100,agent=200",
		"zero":           "agent=0",
		"negative":       "agent=-5",
		"not a number":   "agent=lots",
		"empty value":    "agent=",
		"no equals":      "agent",
		"empty entry":    "agent=100,",
		"bad name":       "ag ent=100",
		"over the bound": "agent=1099511627777",
	} {
		t.Run(name, func(t *testing.T) {
			env := required()
			env["TRESTLE_QUOTA_BYTES_BY_TOKEN"] = value
			setEnv(t, env)
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), "TRESTLE_QUOTA_BYTES_BY_TOKEN") {
				t.Fatalf("Load() = %v, want an error naming TRESTLE_QUOTA_BYTES_BY_TOKEN", err)
			}
		})
	}
}

// With neither new variable set, nothing expires by default and there is no
// admin.
func TestDefaultTTLsAndAdminsAreOffByDefault(t *testing.T) {
	setEnv(t, required())
	c, err := Load()
	if err != nil || c.DefaultTTLByToken != nil || c.AdminTokens != nil {
		t.Fatalf("Load() = %v, %v %v", err, c.DefaultTTLByToken, c.AdminTokens)
	}
}

func TestDefaultTTLByToken(t *testing.T) {
	env := required()
	env["TRESTLE_DEFAULT_TTL_BY_TOKEN"] = " agent = 90d "
	setEnv(t, env)
	c, err := Load()
	if err != nil || len(c.DefaultTTLByToken) != 1 || c.DefaultTTLByToken["agent"] != 90*24*time.Hour {
		t.Fatalf("Load() = %v, %v", err, c.DefaultTTLByToken)
	}
	for name, value := range map[string]string{
		"unknown name": "ghost=90d",
		"duplicate":    "agent=1d,agent=2d",
		"never":        "agent=never",
		"zero":         "agent=0d",
		"not a ttl":    "agent=soon",
		"no equals":    "agent",
		"empty entry":  "agent=1d,",
		"bad name":     "ag ent=1d",
	} {
		t.Run(name, func(t *testing.T) {
			env := required()
			env["TRESTLE_DEFAULT_TTL_BY_TOKEN"] = value
			setEnv(t, env)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), "TRESTLE_DEFAULT_TTL_BY_TOKEN") {
				t.Fatalf("Load() = %v, want an error naming TRESTLE_DEFAULT_TTL_BY_TOKEN", err)
			}
		})
	}
}

func TestAdminTokens(t *testing.T) {
	env := required()
	env["TRESTLE_ADMIN_TOKENS"] = "ops=" + strings.Repeat("ab", 32)
	setEnv(t, env)
	c, err := Load()
	if err != nil || len(c.AdminTokens) != 1 || c.AdminTokens[0].Name != "ops" {
		t.Fatalf("Load() = %v, %+v", err, c.AdminTokens)
	}
	_, uploadHash, _ := strings.Cut(required()["TRESTLE_TOKENS"], "=")
	for name, value := range map[string]string{
		"an upload token's hash": "ops=" + uploadHash,
		"not a hash":             "ops=hunter2",
		"no equals":              "ops",
	} {
		t.Run(name, func(t *testing.T) {
			env := required()
			env["TRESTLE_ADMIN_TOKENS"] = value
			setEnv(t, env)
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), "TRESTLE_ADMIN_TOKENS") || strings.Contains(err.Error(), "hunter2") {
				t.Fatalf("Load() = %v, want an error naming TRESTLE_ADMIN_TOKENS", err)
			}
		})
	}
}
