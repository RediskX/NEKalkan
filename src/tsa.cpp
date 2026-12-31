// NEKalkan — метки времени RFC 3161 (TSA) и проверка CAdES-T.
#include "tsa.h"
#include "asn1.h"
#include "cms.h"
#include "codec.h"

namespace nek {

const char* const DEFAULT_TSA_URL          = "http://tsp.pki.gov.kz:80";
const char* const OID_CT_TST_INFO          = "1.2.840.113549.1.9.16.1.4";
const char* const OID_KZ_TSA_POLICY_GOST15 = "1.2.398.3.3.2.6.4";

static const char* const OID_TSA_SHA1   = "1.3.14.3.2.26";
static const char* const OID_TSA_SHA256 = "2.16.840.1.101.3.4.2.1";
static const char* const OID_TSA_SHA384 = "2.16.840.1.101.3.4.2.2";
static const char* const OID_TSA_SHA512 = "2.16.840.1.101.3.4.2.3";
static const char* const OID_EKU_EXT    = "2.5.29.37";
static const char* const OID_EKU_TSA    = "1.3.6.1.5.5.7.3.8";

static bool str_eq(const char* a, const char* b) {
    size_t i = 0;
    while (a[i] && b[i] && a[i] == b[i]) ++i;
    return a[i] == 0 && b[i] == 0;
}

static bool octets_join_tsa(const Tlv& t, Bytes& out) {
    if (t.tag == T_OCTETSTRING) return out.append(t.val);
    if (t.tag == 0x24) {
        Span s = t.val;
        while (s.n) {
            Tlv c;
            if (!der_next(s, c) || !octets_join_tsa(c, out)) return false;
        }
        return true;
    }
    return false;
}

static HashAlg hash_alg_from_oid(const char* oid) {
    if (str_eq(oid, OID_TSA_SHA256)) return H_SHA256;
    if (str_eq(oid, OID_TSA_SHA1)) return H_SHA1;
    if (str_eq(oid, OID_TSA_SHA384)) return H_SHA384;
    if (str_eq(oid, OID_TSA_SHA512)) return H_SHA512;
    if (str_eq(oid, OID_KZ_GOST2015_HASH512)) return H_STREEBOG512;
    if (str_eq(oid, OID_KZ_GOST2015_HASH256)) return H_STREEBOG256;
    if (str_eq(oid, OID_KZ_LEGACY_HASH)) return H_GOST94;
    return H_NONE;
}

bool tsa_select_params(const SignKey& key, HashAlg& alg, const char*& alg_oid, const char*& req_policy) {
    if (key.type == KEY_GOST2015 && key.gost_size == 64) {
        alg = H_STREEBOG512;
        alg_oid = OID_KZ_GOST2015_HASH512;
        req_policy = OID_KZ_TSA_POLICY_GOST15;
        return true;
    }
    if (key.type == KEY_RSA || key.type == KEY_GOST2015) {
        alg = H_SHA256;
        alg_oid = OID_TSA_SHA256;
        req_policy = 0;
        return true;
    }
    return false;
}

bool tsa_build_request(HashAlg alg, const char* alg_oid, const char* req_policy,
                       Span data, Span nonce_be, Bytes& out_req, Bytes& out_digest) {
    out_req.clear();
    out_digest.clear();
    size_t dn = hash_size(alg);
    if (!dn || !alg_oid) return false;
    u8 dg[64];
    hash_data(alg, data, dg);
    if (!out_digest.append(dg, dn)) return false;

    DerOut o;
    o.begin(T_SEQUENCE);                              // TimeStampReq
    o.integer_u64(1);                                 // version v1(1)
    o.begin(T_SEQUENCE);                              // MessageImprint
    o.begin(T_SEQUENCE);                              // AlgorithmIdentifier
    o.oid(alg_oid);
    o.null();
    o.end();
    o.octets(Span(dg, dn));                           // hashedMessage
    o.end();
    if (req_policy && req_policy[0]) o.oid(req_policy);
    if (nonce_be.n) o.integer_be(nonce_be);
    o.boolean(true);                                  // certReq = TRUE
    o.end();
    if (!o.ok()) return false;
    return out_req.append(o.b.span());
}

bool tsa_parse_tst_info(Span token_der, TstInfo& out) {
    out.policy_oid[0] = 0;
    out.hash_oid[0] = 0;
    out.hashed_message.clear();
    out.serial.clear();
    out.gen_time = 0;
    out.has_nonce = false;
    out.nonce.clear();

    Bytes der;
    if (!ber_to_der(token_der, der)) return false;
    Span s = der.span();
    Tlv ci, oid, ex, sd;
    if (!der_expect(s, T_SEQUENCE, ci)) return false;
    Span in = ci.val;
    if (!der_expect(in, T_OID, oid) || !oid_is(oid.val, "1.2.840.113549.1.7.2") || !der_expect(in, 0xA0, ex)) return false;
    Span exs = ex.val;
    if (!der_expect(exs, T_SEQUENCE, sd)) return false;
    Span sdin = sd.val;
    Tlv ver, algs, encap;
    if (!der_expect(sdin, T_INTEGER, ver) || !der_expect(sdin, T_SET, algs) || !der_expect(sdin, T_SEQUENCE, encap)) return false;
    Span ein = encap.val;
    Tlv ect, e0, oc;
    if (!der_expect(ein, T_OID, ect) || !oid_is(ect.val, OID_CT_TST_INFO) || !der_expect(ein, 0xA0, e0)) return false;
    Span e0s = e0.val;
    if (!der_next(e0s, oc)) return false;
    Bytes tst_bytes;
    if (!octets_join_tsa(oc, tst_bytes)) return false;

    Span ts = tst_bytes.span();
    Tlv tseq;
    if (!der_expect(ts, T_SEQUENCE, tseq)) return false;
    Span t = tseq.val;
    Tlv tver, pol, mi, ser, gtime;
    if (!der_expect(t, T_INTEGER, tver) || !der_expect(t, T_OID, pol) ||
        !der_expect(t, T_SEQUENCE, mi) || !der_expect(t, T_INTEGER, ser) || !der_next(t, gtime))
        return false;

    if (!oid_to_str(pol.val, out.policy_oid, sizeof(out.policy_oid))) return false;
    Span min = mi.val;
    Tlv halg, hmsg;
    if (!der_expect(min, T_SEQUENCE, halg) || !der_expect(min, T_OCTETSTRING, hmsg)) return false;
    Span hain = halg.val;
    Tlv hoid;
    if (!der_expect(hain, T_OID, hoid) || !oid_to_str(hoid.val, out.hash_oid, sizeof(out.hash_oid))) return false;
    if (!out.hashed_message.append(hmsg.val)) return false;
    if (!out.serial.append(ser.val)) return false;
    if (!asn_time_parse(gtime, out.gen_time)) return false;

    // Необязательные поля: accuracy SEQUENCE, ordering BOOLEAN, nonce INTEGER, [0] tsa, [1] extensions
    Tlv opt;
    while (t.n && der_next(t, opt)) {
        if (opt.tag == T_INTEGER) {
            out.has_nonce = true;
            if (!out.nonce.append(opt.val)) return false;
            break;
        }
        if (opt.tag == 0xA0 || opt.tag == 0xA1) break;
    }
    return true;
}

bool tsa_parse_response(Span resp_bytes, const char* expected_oid, Span expected_digest, Span expected_nonce,
                        Bytes& token_der, i64& gen_time, u32& err_code) {
    token_der.clear();
    gen_time = 0;
    err_code = KCR_OK;

    Bytes der;
    if (!ber_to_der(resp_bytes, der)) { err_code = KCR_CADEST_FAILED; return false; }
    Span s = der.span();
    Tlv top, st_seq, st_int;
    if (!der_expect(s, T_SEQUENCE, top)) { err_code = KCR_CADEST_FAILED; return false; }
    Span in = top.val;
    if (!der_expect(in, T_SEQUENCE, st_seq)) { err_code = KCR_CADEST_FAILED; return false; }
    Span stin = st_seq.val;
    if (!der_expect(stin, T_INTEGER, st_int)) { err_code = KCR_CADEST_FAILED; return false; }
    u64 status = 0;
    if (!int_to_u64(st_int.val, status) || (status != 0 && status != 1)) {
        err_code = KCR_CADEST_FAILED;
        return false;
    }
    Tlv tok;
    if (!der_expect(in, T_SEQUENCE, tok)) { err_code = KCR_NOTSATOKEN; return false; }

    TstInfo tst;
    if (!tsa_parse_tst_info(tok.full(), tst)) { err_code = KCR_CADEST_FAILED; return false; }
    if (expected_oid && !str_eq(tst.hash_oid, expected_oid)) { err_code = KCR_VERIFY_TS_HASH; return false; }
    if (expected_digest.n && (tst.hashed_message.n != expected_digest.n ||
                              !ct_eq(tst.hashed_message.p, expected_digest.p, expected_digest.n))) {
        err_code = KCR_VERIFY_TS_HASH;
        return false;
    }
    if (expected_nonce.n && (!tst.has_nonce || !int_magnitude(tst.nonce.span()).eq(int_magnitude(expected_nonce)))) {
        err_code = KCR_CADEST_FAILED;
        return false;
    }

    if (!token_der.append(tok.full())) { err_code = KCR_MEMORY_ERROR; return false; }
    gen_time = tst.gen_time;
    return true;
}

bool tsa_request_token(Span url, const HttpProxy* proxy, const SignKey& key, Span signature_bytes,
                       Bytes& token_der, i64& gen_time, u32& err_code) {
    token_der.clear();
    gen_time = 0;
    err_code = KCR_OK;

    HashAlg alg = H_NONE;
    const char* alg_oid = 0;
    const char* req_policy = 0;
    if (!tsa_select_params(key, alg, alg_oid, req_policy)) {
        err_code = KCR_UNKNOWN_ALG;
        return false;
    }

    u8 nonce[8];
    if (!plat_random(nonce, sizeof(nonce))) {
        err_code = KCR_CREATENONCE;
        return false;
    }
    nonce[0] &= 0x7F;
    if (nonce[0] == 0) nonce[0] = 1;

    Bytes req, digest;
    if (!tsa_build_request(alg, alg_oid, req_policy, signature_bytes, Span(nonce, sizeof(nonce)), req, digest)) {
        err_code = KCR_TSACREATEQUERY;
        return false;
    }

    Span eff_url = url.n ? url : Span(DEFAULT_TSA_URL);
    u32 http_status = 0;
    Bytes http_body;
    if (!plat_http_post(eff_url, Span("application/timestamp-query"), req.span(), proxy, 15000, http_status, http_body) ||
        http_status != 200 || http_body.empty()) {
        err_code = KCR_HTTPERROR;
        return false;
    }

    return tsa_parse_response(http_body.span(), alg_oid, digest.span(), Span(nonce, sizeof(nonce)),
                              token_der, gen_time, err_code);
}

static bool cert_has_tsa_eku(const Cert& c) {
    Span ext;
    if (!c.find_ext(OID_EKU_EXT, ext)) return true;  // если EKU нет — не отвергаем (на случай тестовых УЦ)
    Tlv seq;
    Span s = ext;
    if (!der_expect(s, T_SEQUENCE, seq)) return false;
    Span in = seq.val;
    Tlv o;
    while (in.n && der_next(in, o)) {
        if (o.tag == T_OID && oid_is(o.val, OID_EKU_TSA)) return true;
    }
    return false;
}

bool tsa_verify_token(Span token_der, Span signature_bytes,
                      const Cert* const* anchors, size_t anchors_n,
                      const Cert* const* pool, size_t pool_n,
                      i64 check_time, u32 chain_flags,
                      i64& gen_time, u32& err_code) {
    gen_time = 0;
    err_code = KCR_OK;

    TstInfo tst;
    if (!tsa_parse_tst_info(token_der, tst)) {
        err_code = KCR_CADEST_FAILED;
        return false;
    }
    gen_time = tst.gen_time;

    HashAlg alg = hash_alg_from_oid(tst.hash_oid);
    if (alg == H_NONE) {
        err_code = KCR_UNKNOWN_ALG;
        return false;
    }
    u8 h[64];
    hash_data(alg, signature_bytes, h);
    if (tst.hashed_message.n != hash_size(alg) || !ct_eq(tst.hashed_message.p, h, tst.hashed_message.n)) {
        err_code = KCR_VERIFY_TS_HASH;
        return false;
    }

    CmsMessage m;
    if (!m.parse(token_der)) {
        err_code = KCR_CADEST_FAILED;
        return false;
    }
    // Проверяем подпись и дайджест токена TSA (без рекурсивной проверки TSA внутри TSA).
    // Если проверка времени не отключена (check_time != 0), срок действия сертификата TSA
    // сверяем на момент выпуска метки времени (tst.gen_time).
    i64 tsa_check_time = (check_time != 0 && !(chain_flags & CHAIN_NO_TIME) && tst.gen_time > 0)
                             ? tst.gen_time : check_time;
    if (!m.verify(0, anchors, anchors_n, pool, pool_n, tsa_check_time, chain_flags, false) || m.signers.n == 0) {
        err_code = KCR_CADEST_FAILED;
        return false;
    }
    const SignerResult& r = m.signers[0];
    if (r.digest_ok != 1 || r.signature_ok != 1) {
        err_code = KCR_CADEST_FAILED;
        return false;
    }
    if (r.cert_index >= 0 && !cert_has_tsa_eku(*m.certs.d[r.cert_index])) {
        err_code = KCR_CADEST_FAILED;
        return false;
    }
    if (r.chain_ok == 0) {
        err_code = r.chain_rc ? r.chain_rc : KCR_CACERTNOTFOUND;
        return false;
    }
    if (r.time_ok == 0) {
        err_code = KCR_CERTTIMEINVALID;
        return false;
    }
    return true;
}

}  // namespace nek
