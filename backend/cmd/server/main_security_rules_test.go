package main

import (
	"regexp"
	"testing"
)

func TestHTMLSinkRuleDoesNotTreatDatabaseRawAsXSS(t *testing.T) {
	re := regexp.MustCompile(builtinHTMLSinkPattern)
	for _, safe := range []string{`DB::raw('NOT active')`, `knex.raw(sql)`, `SQLHelper::year('written_at')`} {
		if re.MatchString(safe) {
			t.Fatalf("SQL API marked HTML sink: %s", safe)
		}
	}
	for _, sink := range []string{`element.innerHTML = input`, `<div v-html="body">`, `<%= raw(input) %>`, `mark_safe(input)`} {
		if !re.MatchString(sink) {
			t.Fatalf("HTML sink lost: %s", sink)
		}
	}
	url := regexp.MustCompile(builtinDynamicURLPattern)
	if !url.MatchString(`<a :href="file.cdn_url">`) || url.MatchString(`<a href="https://example.org">`) {
		t.Fatal("dynamic URL rule scope incorrect")
	}
}

func TestJavaSecurityBuiltinRecallPatterns(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		unsafe  string
		safe    string
	}{
		{
			name: "algorithm constant passed to crypto API", pattern: builtinWeakCryptoPattern,
			unsafe: `private static final String ALGORITHM = "MD5";
public byte[] calculateHash(String password) { return MessageDigest.getInstance(ALGORITHM).digest(password.getBytes()); }`,
			safe: `private static final String ALGORITHM = "SHA-512";`,
		},
		{
			name: "cleartext Tink keyset", pattern: builtinCleartextTinkPattern,
			unsafe: `CleartextKeysetHandle.write(keysetHandle, JsonKeysetWriter.withFile(keyset));`,
			safe:   `keysetHandle.write(JsonKeysetWriter.withFile(keyset), masterKey);`,
		},
		{
			name: "low PBKDF2 iteration count", pattern: builtinLowPBKDF2Pattern,
			unsafe: `private static final int ITERATIONS = 10000;
private static final int HASH_SIZE = 512;
PBEKeySpec spec = new PBEKeySpec(password, salt, ITERATIONS, HASH_SIZE);`,
			safe: `private static final int ITERATIONS = 600000;
PBEKeySpec spec = new PBEKeySpec(password, salt, ITERATIONS, HASH_SIZE);`,
		},
		{
			name: "raw JSP request output", pattern: builtinJSPReflectedXSSPattern,
			unsafe: `<div>Name <%= request.getParameter("name") %></div>`,
			safe:   `<c:out value="${param.name}" escapeXml="true"/>`,
		},
		{
			name: "HttpOnly disabled", pattern: builtinMissingHTTPOnlyPattern,
			unsafe: `<http-only>false</http-only>`,
			safe:   `<http-only>true</http-only>`,
		},
		{
			name: "H2 console permitAll", pattern: builtinExposedH2ConsolePattern,
			unsafe: `.requestMatchers("/*", "/h2-console/**").permitAll()`,
			safe:   `.antMatchers("/h2-console/**").hasRole("ADMIN")`,
		},
		{
			name: "AES decryption reuses uninitialized cipher IV", pattern: builtinAESImplicitIVPattern,
			unsafe: `cipher.init(Cipher.DECRYPT_MODE, secretKeySpec,
    new IvParameterSpec(cipher.getIV()));`,
			safe: `byte[] iv = Arrays.copyOfRange(ciphertext, 0, IV_LENGTH);
cipher.init(Cipher.DECRYPT_MODE, secretKeySpec, new IvParameterSpec(iv));`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			re := regexp.MustCompile(test.pattern)
			if !re.MatchString(test.unsafe) {
				t.Fatalf("builtin pattern missed JavaSecurity-style unsafe evidence: %s", test.unsafe)
			}
			if re.MatchString(test.safe) {
				t.Fatalf("builtin pattern matched the safe control: %s", test.safe)
			}
		})
	}
}

func TestWeakCryptoPatternDoesNotTreatJavaClassNameAsMD5Invocation(t *testing.T) {
	re := regexp.MustCompile(builtinWeakCryptoPattern)
	if re.MatchString(`private final MD5 md5 = new MD5();`) {
		t.Fatal("Java MD5 test helper construction was treated as a weak-primitive invocation")
	}
}

func TestH2ConsoleRuleSupportsLegacyAndModernSpringSecurityDSL(t *testing.T) {
	re := regexp.MustCompile(builtinExposedH2ConsolePattern)
	for _, source := range []string{
		`.antMatchers("/*", "/h2-console/**").permitAll()`,
		`.requestMatchers("/*", "/h2-console/**").permitAll()`,
	} {
		if !re.MatchString(source) {
			t.Fatalf("H2 console rule missed Spring Security syntax: %s", source)
		}
	}
}
