"""Phase 3: cryptographic rules use exact token/API matching."""
from tests.helpers import candidates, real_target, run_rule, source_target


def java(body: str, cls: str = "Crypto", pkg: str = "com.lab.app") -> str:
    return f"package {pkg};\nimport javax.crypto.*;\npublic class {cls} {{\n{body}\n}}"


def test_des_detected_at_call_site(tmp_path):
    t = source_target(tmp_path, java('byte[] enc() throws Exception { Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding"); return null; }'))
    (f,) = candidates("WEAK_CIPHER_ALGORITHM", t)
    assert f.title.endswith("DES") and f.confidence == "high" and f.status == "candidate"
    assert f.evidence[0].data["api"] == "Cipher.getInstance" and f.affected_component == "com.lab.app.Crypto.enc"


def test_des_does_not_match_description_or_comments(tmp_path):
    src = java('''
    // Cipher.getInstance("DES") - old code, removed
    /* DESede was used before */
    static final String DESCRIPTION = "DESCRIPTION of the DES-like DESIGN";
    String describe() { return DESCRIPTION + " DES"; }
    void ok() throws Exception { Cipher c = Cipher.getInstance("AES/GCM/NoPadding"); }''')
    t = source_target(tmp_path, src)
    for rule in ("WEAK_CIPHER_ALGORITHM", "ECB_MODE", "WEAK_HASH", "STATIC_IV", "HARDCODED_CRYPTO_KEY",
                 "INSECURE_CRYPTO_CONFIG"):
        assert candidates(rule, t) == [], rule


def test_bare_des_string_without_crypto_api_is_not_a_finding(tmp_path):
    t = source_target(tmp_path, java('static final String MODE = "DES"; String label() { return MODE; }'))
    assert candidates("WEAK_CIPHER_ALGORITHM", t) == []


def test_transformation_string_without_traced_call_is_low_confidence(tmp_path):
    t = source_target(tmp_path, java('static final String[] OPTIONS = {"DESede/CBC/PKCS5Padding"};'))
    (f,) = candidates("WEAK_CIPHER_ALGORITHM", t)
    assert f.confidence == "low"


def test_constant_resolved_through_field(tmp_path):
    t = source_target(tmp_path, java('static final String T = "RC4"; void e() throws Exception { Cipher.getInstance(T); }'))
    (f,) = candidates("WEAK_CIPHER_ALGORITHM", t)
    assert "RC4" in f.title and f.evidence[0].data["args"][0]["field"] == "T"


def test_ecb_explicit_implicit_and_safe(tmp_path):
    t = source_target(tmp_path, java('''
    void a() throws Exception { Cipher.getInstance("AES/ECB/PKCS5Padding"); }
    void b() throws Exception { Cipher.getInstance("AES"); }
    void c() throws Exception { Cipher.getInstance("AES/GCM/NoPadding"); }
    void d() throws Exception { Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); }'''))
    found = {f.affected_component.rsplit(".", 1)[-1]: f for f in candidates("ECB_MODE", t)}
    assert set(found) == {"a", "b"}
    assert found["a"].confidence == "high" and found["b"].confidence == "medium"


def test_weak_hash_requires_security_context(tmp_path):
    t = source_target(tmp_path, java('''
    String hashPassword(String p) throws Exception { MessageDigest.getInstance("MD5"); return p; }
    String cacheKey(String url) throws Exception { MessageDigest.getInstance("MD5"); return url; }
    void verifySignature() throws Exception { Signature.getInstance("SHA1withRSA"); }
    void strong() throws Exception { MessageDigest.getInstance("SHA-256"); }''', cls="Hasher"))
    found, suppressed = run_rule("WEAK_HASH", t)
    comps = {f.affected_component.rsplit(".", 1)[-1]: f for f in found}
    assert set(comps) == {"hashPassword", "verifySignature"}
    assert comps["hashPassword"].confidence == "medium" and comps["verifySignature"].confidence == "high"
    assert any("non-security" in s.reason for s in suppressed)


def test_static_iv_and_hardcoded_key(tmp_path):
    t = source_target(tmp_path, java('''
    void e() throws Exception {
        SecretKeySpec k = new SecretKeySpec("0123456789abcdef".getBytes(), "AES");
        IvParameterSpec iv = new IvParameterSpec(new byte[16]);
        IvParameterSpec iv2 = new IvParameterSpec(new byte[]{1, 2, 3, 4});
    }
    void ok(byte[] iv, byte[] key) throws Exception { new IvParameterSpec(iv); new SecretKeySpec(key, "AES"); }'''))
    keys = candidates("HARDCODED_CRYPTO_KEY", t)
    ivs = candidates("STATIC_IV", t)
    assert len(keys) == 1 and keys[0].severity == "high"
    assert len(ivs) == 2 and all(f.affected_component.endswith(".e") for f in ivs)


def test_insecure_crypto_configuration(tmp_path):
    t = source_target(tmp_path, java('''
    void a() throws Exception { SecureRandom r = new SecureRandom(); r.setSeed(42); }
    void b() throws Exception { Cipher.getInstance("RSA/ECB/NoPadding"); }
    void c() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(1024); }
    void d() throws Exception { new PBEKeySpec(pw, salt, 1000, 256); }'''))
    found = candidates("INSECURE_CRYPTO_CONFIG", t)
    # setSeed/initialize are on variables: receiver type unknown -> only resolved-type calls count
    titles = " ".join(f.title for f in found)
    assert "RSA without padding" in titles and "PBKDF iteration count of 1000" in titles
    rsa = next(f for f in found if "RSA" in f.title)
    assert [m.mastg_id for m in rsa.mappings] == ["MASTG-TEST-0014"]


def test_smali_crypto_detection(tmp_path):
    smali = '''.class public Lcom/lab/app/Vault;
.method public enc()V
    const-string v0, "DES/ECB/PKCS5Padding"
    invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;
    const/16 v1, 0x200
    invoke-virtual {v2, v1}, Ljava/security/KeyPairGenerator;->initialize(I)V
    return-void
.end method'''
    t = source_target(tmp_path, smali, "Vault.smali")
    assert len(candidates("WEAK_CIPHER_ALGORITHM", t)) == 1
    assert len(candidates("ECB_MODE", t)) == 1
    (cfg,) = candidates("INSECURE_CRYPTO_CONFIG", t)
    assert "512 bits" in cfg.title


def test_library_crypto_is_suppressed(tmp_path):
    t = source_target(tmp_path, java('void e() throws Exception { Cipher.getInstance("DES"); }',
                                     pkg="org.bouncycastle.crypto"))
    found, suppressed = run_rule("WEAK_CIPHER_ALGORITHM", t)
    assert found == [] and suppressed


def test_real_binary_eye_crypto_signals():
    t = real_target()
    assert candidates("WEAK_CIPHER_ALGORITHM", t) == [] and candidates("ECB_MODE", t) == []
    weak = candidates("WEAK_HASH", t)
    # Binary Eye shows MD5/SHA-1 digests of scanned content: the purpose is not security-sensitive,
    # but the obfuscated context cannot prove it, so only low-confidence candidates are produced.
    assert {f.title for f in weak} == {"Weak hash algorithm: MD5", "Weak hash algorithm: SHA-1"}
    assert all(f.confidence == "low" and f.severity == "low" for f in weak)
