package com.b3xal.headeranalyzer.analyzer;

import com.b3xal.headeranalyzer.model.HeaderFinding;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Real false positives reported from production minified bundles: key-ish field names assigned a
 * plain word, a template-literal key, a member expression or a template interpolation must not be
 * reported as credentials, while genuine secrets in the same bundles still are.
 */
class CredentialMinifiedBundleFalsePositiveTest {

    private static List<HeaderFinding> scan(String body) {
        return CredentialBodyAnalyzer.analyze(body, "text/javascript", "response", null);
    }
    private static boolean any(String body) {
        return scan(body).stream().anyMatch(f -> f.headerValue != null);
    }

    @Test
    void keyFieldsWithPlainOrCodeValuesAreNotCredentials() {
        assertFalse(any("{key:`setDefaults`,value:function($){a(f,$)}}"), "plain identifier value");
        assertFalse(any("return{key:`extra-${i}`,title:o.title,isFirst:!1}"), "template-literal key");
        assertFalse(any("return{key:`gallery-${o.pageId}`,title:o.title,editRoute:null}"), "interpolated key");
        assertFalse(any("{labelKey:`Colombia`,url:`https://stats.uptimerobot.com/2KwXWc5Gb2`,status:this.x}"),
                "country label under labelKey");
        assertFalse(any("case`1.2.840.10045.2.1`:return h.subjectPrivateKey=h.subjectPublicKey,{type:`ec`};"),
                "member expression assigned to a *privateKey field");
    }

    @Test
    void methodDescriptorsAreNotGenericKeysEvenWithAProviderElsewhereInTheBundle() {
        String bundle = "const captcha='https://www.google.com/recaptcha/api.js';"
                + "const methods=[{key:\"renderFormattedPreview\",value:function(e){return e}},"
                + "{key:\"updatePreviewController\",value:function(e){return e}},"
                + "{'key':'compositionState','get':function(){return this.state}}];";
        String assignment = "key:\"Z1i7xWzQpqQmsWk5bx6DBkIS\"";
        var findings = scan(bundle + "const config={" + assignment + "};");
        assertEquals(1, findings.size());
        assertEquals(assignment, findings.getFirst().headerValue);
    }

    @Test
    void largeBundleKeepsExplicitAndSignatureMatchesAlongsideMethodDescriptors() {
        String github = "gh" + "p_" + "A1B2C3D4E5F6G7H8J9K0".repeat(2).substring(0, 36);
        String explicit = "apiKey:\"Z1i7xWzQpqQmsWk5bx6DBkIS\"";
        String generic = "key:\"mD8hQ2A9JxV7sY4pKcR6Wz3q\"";
        StringBuilder bundle = new StringBuilder("const captcha='https://www.google.com/recaptcha/api.js';");
        for (int i = 0; i < 80; i++) {
            bundle.append("{key:\"buildCompositionController").append(i)
                    .append("\",value:async function(){return 1}};");
        }
        bundle.append("{").append(explicit).append(",value:function(){}};")
                .append("{").append(generic).append(",value:buildConfig()};")
                .append("{key:\"").append(github).append("\",value:function(){}};");

        assertEquals(java.util.Set.of(explicit, generic, github), scan(bundle.toString()).stream()
                .map(f -> f.headerValue).collect(java.util.stream.Collectors.toSet()));
    }

    @Test
    void templateInterpolatedUrlQueryValueIsNotACredential() {
        assertFalse(any("#n(){return`https://maps.googleapis.com/maps/api/js?key="
                + "${this.e.webSettings?.googleMapsDefaultKey??``}&libraries=marker`}"),
                "query value is a ${...} interpolation, not a key");
    }

    @Test
    void genuineSecretsInTheSameBundlesAreStillReported() {
        assertTrue(any("commonSettings={authClientId:`con20app-mscon20`,authSecret:`Z1i7xWzQpqQmsWk5bx6DBkIS`}"),
                "real authSecret");
        assertTrue(any("webSettings={uptimeRobotReadOnlyApiKey:`ur1658asdffsf15f99`}"),
                "real *ApiKey");
        // Synthetic, push-protection-safe Google key shape (sequential, not a real-looking key).
        assertTrue(scan("webSettings={googleMapsDefaultKey:`AIza12345678901234567890123456789012345`}")
                .stream().anyMatch(f -> f.issueName != null && f.issueName.contains("Google API key")),
                "Google Maps API key shape");
    }

    @Test
    void comparisonsDoNotTurnTheRightHandSideIntoAnUnquotedAssignment() {
        String enumAccess = "s.t.INDEXED_BY_TAG";
        assertTrue(scan("a.apiKey===" + enumAccess + "&&load();"
                + "b.apikey==" + enumAccess + "&&load();"
                + "c.apikey === " + enumAccess + "&&load();"
                + "x.apiKey!==Z1i7xWzQpqQmsWk5bx6DBkIS;").isEmpty());
        assertTrue(scan("x.apiKey==='Z1i7xWzQpqQmsWk5bx6DBkIS';").isEmpty());
        assertFalse(scan("x.apiKey='Z1i7xWzQpqQmsWk5bx6DBkIS';").isEmpty());
    }

    @Test
    void ignoresQualifiedEnumAliasesAndKeepsTheActualConfiguredValue() {
        String value = "82c3a9d57f04b168d34a810be5f72c90"
                + "6d7b3a5810c47e2fa91d32b5e68970c4";
        String body = "const names=(function(j){return j.MEDIA_API_KEY=\"mediaApiKey\","
                + "j.APP_SECRET='appSecret',j})(names||{});"
                + "const env={\"mediaApiKey\":\"" + value + "\"};";
        var findings = scan(body);
        assertEquals(1, findings.size());
        assertEquals("\"mediaApiKey\":\"" + value + "\"", findings.getFirst().headerValue);
    }
}
