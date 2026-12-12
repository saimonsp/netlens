#!/usr/bin/env python3
"""Smoke tests offline do NetLens (sem rede, sem segredos): AES/GCM, su_encrypt,
parser de blocos SU e estatisticas do relatorio. Rode: python3 tests/smoke_test.py"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import report  # noqa: E402
import router  # noqa: E402


def main():
    # AES-128: vetor NIST FIPS-197
    w = router._key_expansion(bytes.fromhex("000102030405060708090a0b0c0d0e0f"))
    ct = router._aes_enc_block(bytes.fromhex("00112233445566778899aabbccddeeff"), w)
    assert ct.hex() == "69c4e0d86a7b0430d8cdb78070b4c55a", ct.hex()
    assert router._aes_dec_block(ct, w).hex() == "00112233445566778899aabbccddeeff"
    print("AES-128 vetor NIST: OK")

    # GCM: round-trip + deteccao de adulteracao
    key = bytes(16); nonce = bytes(12)
    c, tag = router._gcm_crypt(key, nonce, b"minha-senha-secreta")
    assert router._gcm_crypt(key, nonce, c, decrypt=True, tag_in=tag) == b"minha-senha-secreta"
    try:
        router._gcm_crypt(key, nonce, b"X" + c[1:], decrypt=True, tag_in=tag)
        raise AssertionError("adulteracao nao detectada")
    except ValueError:
        pass
    print("AES-GCM round-trip + tamper: OK")

    # su_encrypt: saida no alfabeto, comprimento = max(len(t), len(chave))
    enc = router._su_encrypt("senha123")
    assert len(enc) == max(len("senha123"), len(router._DEF_KEY))
    assert all(ch in router._DEF_ALPHA for ch in enc)
    assert enc == router._su_encrypt("senha123")
    print("su_encrypt: OK")

    # Parser de blocos SU (formato das respostas do roteador)
    text = ("00000\r\nid 9|1,0,0\r\nhostName 0 Galaxy%20A14\r\nhostName 1 \r\n"
            "mac 0 aa-bb-cc\r\nip 0 192.168.1.110\r\nid 2|1,0,0\r\nnum 3\r\n")
    blocks = router._parse_mer_blocks(text)
    assert blocks["9"]["hostName"][0] == "Galaxy A14", blocks
    assert blocks["9"]["mac"][0] == "aa-bb-cc"
    assert blocks["2"]["num"] == "3"
    assert router._list_field(blocks["9"], "hostName") == ["Galaxy A14", ""]
    print("parser de blocos SU: OK")

    # Estatisticas do relatorio com registros sinteticos
    recs = [{"hour": 9, "ts": "2026-01-01T09:00:00-03:00", "gateway": {"avg_ms": 3.0},
             "ext_1111": {"avg_ms": 12.0}, "wifi": {"signal_dbm": -55}},
            {"hour": 16, "ts": "2026-01-01T16:00:00-03:00", "gateway": {"avg_ms": 90.0},
             "ext_1111": {"avg_ms": 120.0}, "wifi": {"signal_dbm": -80}}]
    s = report.stats(recs)
    assert s["gateway_ms"]["mean"] == 46.5, s["gateway_ms"]
    assert s["beyond_gw_ms"]["mean"] == 19.5  # (12-3 + 120-90)/2
    print("report.stats: OK")

    # Importa o dashboard sem subir servidor (main guard)
    import dashboard  # noqa: F401
    print("import dashboard: OK")
    print("SMOKE TESTS OK")


if __name__ == "__main__":
    main()
