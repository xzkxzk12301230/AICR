package scan

import (
	"context"
	"strings"
	"testing"

	"github.com/aicr/platform/internal/services/ai"
)

const webSecurityConfigPath = "access-control/src/main/java/demo/WebSecurityConfig.java"

// Every JavaSecurity module declares its own demo.WebSecurityConfig.
const csrfSecurityConfigPath = "csrf/src/main/java/demo/WebSecurityConfig.java"

const webSecurityConfigSource = `package demo;

import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.method.configuration.EnableGlobalMethodSecurity;

@Configuration
@EnableGlobalMethodSecurity(prePostEnabled = true)
public class WebSecurityConfig extends WebSecurityConfigurerAdapter {
    @Autowired
    public void configureGlobal(AuthenticationManagerBuilder auth) throws Exception {
        auth.inMemoryAuthentication().withUser("userA").password("{noop}a").roles("USER");
    }

    @Override
    protected void configure(HttpSecurity http) throws Exception {
        http.authorizeRequests().anyRequest().authenticated();
    }
}
`

func classHeaderFixture(t *testing.T) *repositoryEvidenceResolver {
	t.Helper()
	root, selected, index := semanticFixture(t, map[string]string{
		webSecurityConfigPath:  webSecurityConfigSource,
		csrfSecurityConfigPath: strings.Replace(webSecurityConfigSource, "@EnableGlobalMethodSecurity(prePostEnabled = true)\n", "", 1),
	})
	return newRepositoryEvidenceResolver(root, selected, index)
}

func referencesCover(refs []ai.RepositorySourceReference, line int, text string) bool {
	for _, ref := range refs {
		if ref.FilePath == webSecurityConfigPath && ref.Line <= line && line <= ref.EndLine && strings.Contains(ref.Code, text) {
			return true
		}
	}
	return false
}

// 2026-10-14 java: a business chain asked three times for WebSecurityConfig
// lines 1-36 with its qualified class name, which every module declares.
// Only that file's methods came back, so whether @EnableGlobalMethodSecurity
// activated @PostAuthorize stayed unknown.
func TestClassSymbolWithExplicitIntervalDeliversTheInterval(t *testing.T) {
	r := classHeaderFixture(t)
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: webSecurityConfigPath, LineNumber: 15},
		[]ai.EvidenceRequest{{Kind: "global_auth_config", Symbol: "demo.WebSecurityConfig", FilePath: webSecurityConfigPath, Line: 1, EndLine: 8}})
	if !referencesCover(out.References, 7, "@EnableGlobalMethodSecurity(prePostEnabled = true)") {
		t.Fatalf("the requested class header interval was not delivered: %+v", out.References)
	}
	for _, missing := range out.Missing {
		if strings.HasPrefix(missing, "local_lookup_unresolved") {
			t.Fatalf("a delivered interval was reported unresolved: %v", out.Missing)
		}
	}
}

func TestClassSymbolDeliversItsAnnotations(t *testing.T) {
	r := classHeaderFixture(t)
	out := r.resolve(context.Background(), ai.FindingInput{FilePath: webSecurityConfigPath, LineNumber: 15},
		[]ai.EvidenceRequest{{Kind: "global_auth_config", Symbol: "WebSecurityConfig", FilePath: webSecurityConfigPath}})
	if !referencesCover(out.References, 7, "@EnableGlobalMethodSecurity(prePostEnabled = true)") || !referencesCover(out.References, 8, "public class WebSecurityConfig") {
		t.Fatalf("a class request did not deliver the class annotations: %+v", out.References)
	}
	if !referencesCover(out.References, 15, "protected void configure(HttpSecurity http)") {
		t.Fatalf("the class methods are no longer delivered: %+v", out.References)
	}
	// A method request is unchanged: no class header.
	method := r.resolve(context.Background(), ai.FindingInput{FilePath: webSecurityConfigPath, LineNumber: 15},
		[]ai.EvidenceRequest{{Kind: "source", Symbol: "WebSecurityConfig#configure", FilePath: webSecurityConfigPath}})
	if referencesCover(method.References, 7, "@EnableGlobalMethodSecurity") {
		t.Fatalf("a method request also received the class header: %+v", method.References)
	}
}
