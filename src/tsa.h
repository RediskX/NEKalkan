// NEKalkan — метки времени RFC 3161 (TSA) и проверка CAdES-T.
#pragma once
#include "rt.h"
#include "hash.h"
#include "keystore.h"
#include "plat.h"
#include "x509.h"

namespace nek {

extern const char* const DEFAULT_TSA_URL;           // "http://tsp.pki.gov.kz:80"
extern const char* const OID_CT_TST_INFO;           // "1.2.840.113549.1.9.16.1.4"
extern const char* const OID_KZ_TSA_POLICY_GOST15;  // "1.2.398.3.3.2.6.4"

struct TstInfo {
    char policy_oid[64];
    char hash_oid[64];
    Bytes hashed_message;
    Bytes serial;
    i64 gen_time = 0;
    bool has_nonce = false;
    Bytes nonce;
};

// Выбор алгоритма хэша и политики TSA под ключ подписанта.
bool tsa_select_params(const SignKey& key, HashAlg& alg, const char*& alg_oid, const char*& req_policy);

// Построить DER запроса RFC 3161 TimeStampReq для данных data.
bool tsa_build_request(HashAlg alg, const char* alg_oid, const char* req_policy,
                       Span data, Span nonce_be, Bytes& out_req, Bytes& out_digest);

// Извлечь и разобрать TSTInfo из TimeStampToken (CMS SignedData).
bool tsa_parse_tst_info(Span token_der, TstInfo& out);

// Разобрать TimeStampResp, сверить status, messageImprint и nonce; вернуть DER токена и genTime.
bool tsa_parse_response(Span resp_bytes, const char* expected_oid, Span expected_digest, Span expected_nonce,
                        Bytes& token_der, i64& gen_time, u32& err_code);

// Запросить TimeStampToken по HTTP/HTTPS у TSA-сервера (подписывается значение signature_bytes из SignerInfo).
bool tsa_request_token(Span url, const HttpProxy* proxy, const SignKey& key, Span signature_bytes,
                       Bytes& token_der, i64& gen_time, u32& err_code);

// Проверить CAdES-T токен метки времени: TSTInfo, messageImprint == hash(signature_bytes), подпись и цепочку TSA.
bool tsa_verify_token(Span token_der, Span signature_bytes,
                      const Cert* const* anchors, size_t anchors_n,
                      const Cert* const* pool, size_t pool_n,
                      i64 check_time, u32 chain_flags,
                      i64& gen_time, u32& err_code);

}  // namespace nek
