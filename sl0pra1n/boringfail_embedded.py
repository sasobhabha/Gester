"""Embedded genuine public wildcard chain for CVE-2026-114015 (boringfail).

This tracked module holds the public certificate chain (leaf + intermediates)
and public root anchor captured from the validated runtime cache, encoded as
base64 DER so no PEM markers/private keys live in the repository and the
offline secret scanner stays strict.  There are no private keys here: the
attacker key is generated locally at runtime (``data/tls/boringfail/attacker.key``)
and never committed.

Provenance (captured 2026-12-24 from the validated Air cache, source=cache):

* suffix: ``wnemaa4u.07151129.xyz``
* leaf: ``*.wnemaa4u.07151129.xyz`` issued by Let's Encrypt YE1
* leaf notBefore: 2026-12-05T03:18:39Z
* leaf notAfter:  2027-03-05T03:18:38Z
* chain (leaf -> YE1 -> cross-signed Root YE):
  SHA-256 of normalized PEM = 22b959f46f1f6e004e4a09168ba3940edd2608b4946a1d3ea069e50d98c7d6e2
* leaf DER SHA-256 = 8aa139091c33b5bc795b5b0f725e0baf23e8283a809eb95d6e5e9116095c5dae
* root anchor (ISRG Root X2) DER SHA-256 =
  69729b8e15a86efc177a57afb7171dfc64add28c2fca8cf1507e34453ccb1470
* root-anchor.pem file SHA-256 (normalized PEM bytes) =
  a13d881e11fe6df181b53841f9fa738a2d7ca9ae7be3d53c866f722b4242b013

Renewal: the embedded chain is public and valid through 2027-03-05.  Replace
these constants with a freshly validated public chain/root before expiry (or
supply ``--boringfail-chain`` / ``W18_BORINGFAIL_CHAIN`` + a matching root
offline).  Runtime never fetches from the network; expired/invalid embedded
material falls back to the local CA/multi-SAN path.
"""
import base64

SUFFIX = "wnemaa4u.07151129.xyz"
LEAF_SHA256 = (
    "8aa139091c33b5bc795b5b0f725e0baf23e8283a809eb95d6e5e9116095c5dae"
)
CHAIN_SHA256 = (
    "22b959f46f1f6e004e4a09168ba3940edd2608b4946a1d3ea069e50d98c7d6e2"
)
ROOT_SHA256 = (
    "69729b8e15a86efc177a57afb7171dfc64add28c2fca8cf1507e34453ccb1470"
)
ROOT_PEM_SHA256 = (
    "a13d881e11fe6df181b53841f9fa738a2d7ca9ae7be3d53c866f722b4242b013"
)
NOT_BEFORE = "2026-12-05T03:18:39Z"
NOT_AFTER = "2027-03-05T03:18:38Z"
FETCHED_AT = "2026-12-24T06:39:26Z"

# Base64 DER, leaf first: leaf -> YE1 -> cross-signed Root YE.
CHAIN_DER_B64 = (
    # leaf: CN=*.wnemaa4u.07151129.xyz
    "MIIDnjCCAyOgAwIBAgISBuAVTLno3gbdt5hQFtxoYHPzMAoGCCqGSM49BAMDMDMx"
    "CzAJBgNVBAYTAlVTMRYwFAYDVQQKEw1MZXQncyBFbmNyeXB0MQwwCgYDVQQDEwNZ"
    "RTEwHhcNMjYxMjA1MDMxODM5WhcNMjcwMzA1MDMxODM4WjAiMSAwHgYDVQQDDBcq"
    "LnduZW1hYTR1LjA3MTUxMTI5Lnh5ejBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA"
    "BBnFOR5ni56L//ZlSQZ7JNBChQFqks0iwSglLWQc6onGW65waaEH/DCuKptK60Cb"
    "NxlmilvqLH/xkUFsVM0NjqCjggImMIICIjAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0l"
    "BAwwCgYIKwYBBQUHAwEwDAYDVR0TAQH/BAIwADAdBgNVHQ4EFgQUsAMM3nPVzvlM"
    "PN7UVvl++46L/4EwHwYDVR0jBBgwFoAUuyDKRwv+1+Wc+Y8JKqOMN0WxvNgwMwYI"
    "KwYBBQUHAQEEJzAlMCMGCCsGAQUFBzAChhdodHRwOi8veWUxLmkubGVuY3Iub3Jn"
    "LzAiBgNVHREEGzAZghcqLnduZW1hYTR1LjA3MTUxMTI5Lnh5ejATBgNVHSAEDDAK"
    "MAgGBmeBDAECATAvBgNVHR8EKDAmMCSgIqAghh5odHRwOi8veWUxLmMubGVuY3Iu"
    "b3JnLzExNi5jcmwwggEMBgorBgEEAdZ5AgQCBIH9BIH6APgAdgBGojlnxg22RofG"
    "bz35mZR2k6amESCEV9VV5+PQodm2RgAAAaJEa4+AAAAEAwBHMEUCIQDpWv5GqeZh"
    "cBK83xe9tO8d0/xGcbvuUYaWsu0EDb3YuwIgBQjdFsrPkTffGVhlpzXUJ+EtdUtJ"
    "J4a7FA47gR6TzcIAfgCigQAYc04Xbh1H4JVA84G6VGaXzWOoQ1BxbrgJTtrxDQAA"
    "AaJEa4/LAAgAAAUAXqDW7QQDAEcwRQIgCDXbxOlXZ88GG85r9rkqjbHEHv2ctRPe"
    "LMScbSj2akcCIQDyitGH2cjqs92dR8la8cGIFBYDc0SpDTsGr4S3J+BzgjAKBggq"
    "hkjOPQQDAwNpADBmAjEA5TcyNWTaAKH2x2Desxgj3wbi9l727QsekpniFPWIyjch"
    "UDOIluaulVwV7Km6l1oxAjEA5syYS7Ftn36ShiarUZWwC5lTrj+OOGZEJcTTqcd1"
    "lTsEw/MonMtoyc5FVKxPhW9Y",
    # intermediate: Let's Encrypt YE1
    "MIICizCCAhGgAwIBAgIQXd1w3TH4AchcGGp6BLgK/jAKBggqhkjOPQQDAzAuMQsw"
    "CQYDVQQGEwJVUzENMAsGA1UEChMESVNSRzEQMA4GA1UEAxMHUm9vdCBZRTAeFw0y"
    "NTA5MDMwMDAwMDBaFw0yODA5MDIyMzU5NTlaMDMxCzAJBgNVBAYTAlVTMRYwFAYD"
    "VQQKEw1MZXQncyBFbmNyeXB0MQwwCgYDVQQDEwNZRTEwdjAQBgcqhkjOPQIBBgUr"
    "gQQAIgNiAAQHZVB1/mimla2hfSurylScjPMZaOJXLz/NnAc2sylm8WDyhU9Ccp+z"
    "ASQi5vSwGGJjSGklkD9fdPR8GpyDIOIjCEfrnbt/v+ZSEPLLEGbaM6EccDbN7p9x"
    "teIm2Avf+ryjge4wgeswDgYDVR0PAQH/BAQDAgGGMBMGA1UdJQQMMAoGCCsGAQUF"
    "BwMBMBIGA1UdEwEB/wQIMAYBAf8CAQAwHQYDVR0OBBYEFLsgykcL/tflnPmPCSqj"
    "jDdFsbzYMB8GA1UdIwQYMBaAFKPIJlqOoUzQNWP8myPIOq5W809WMDIGCCsGAQUF"
    "BwEBBCYwJDAiBggrBgEFBQcwAoYWaHR0cDovL3llLmkubGVuY3Iub3JnLzATBgNV"
    "HSAEDDAKMAgGBmeBDAECATAnBgNVHR8EIDAeMBygGqAYhhZodHRwOi8veWUuYy5s"
    "ZW5jci5vcmcvMAoGCCqGSM49BAMDA2gAMGUCMQDgjUEahFT/h3DRakqiPZpLvPgf"
    "Zwkt6K2EOMmh1nvEzl83eMLYcod4GCl3b0J1Nn0CMBNYmEQJb4CEG5WoOe7aRn/L"
    "VKu6saHmHEynI7ysIPd8zQsK1HdmhlHKlw9Z5GpGvA==",
    # cross-signed Root YE (issued by ISRG Root X2)
    "MIICpjCCAiugAwIBAgIRAIchZfw0tuX7qK3Vs3BftTowCgYIKoZIzj0EAwMwTzEL"
    "MAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2VhcmNo"
    "IEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDIwHhcNMjYwNTEzMDAwMDAwWhcN"
    "MzIwOTAyMjM1OTU5WjAuMQswCQYDVQQGEwJVUzENMAsGA1UEChMESVNSRzEQMA4G"
    "A1UEAxMHUm9vdCBZRTB2MBAGByqGSM49AgEGBSuBBAAiA2IABDwS/6vhrcVqcbBo"
    "+wgdI3fwn9x7DNJJOY/lTOti0vkwuRN87RhEhTH17E7XyFjWsPYhIPt/wzOqxTd2"
    "b+4ZJNy9ID04YywF9U5zasDVyGSNErVNtz8uSGh5izW87j77GaOB6zCB6DAOBgNV"
    "HQ8BAf8EBAMCAQYwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDwYDVR0TAQH/BAUwAwEB"
    "/zAdBgNVHQ4EFgQUo8gmWo6hTNA1Y/ybI8g6rlbzT1YwHwYDVR0jBBgwFoAUfEKW"
    "rt5LSDv6kviejM9ti6lyN5UwMgYIKwYBBQUHAQEEJjAkMCIGCCsGAQUFBzAChhZo"
    "dHRwOi8veDIuaS5sZW5jci5vcmcvMBMGA1UdIAQMMAowCAYGZ4EMAQIBMCcGA1Ud"
    "HwQgMB4wHKAaoBiGFmh0dHA6Ly94Mi5jLmxlbmNyLm9yZy8wCgYIKoZIzj0EAwMD"
    "aQAwZgIxAMU19WCtmxVND8UHBZRoma49Z7jPs64Dma0eTu1OChVbB/2J7GV3nvYK"
    "Ax54uk1G9QIxAO0miLVJu8PLNiXXXkiE/gsK3CTRTF/aeo4bMX42Zw40csRU6AC2"
    "6hSW1/IWaas6dg==",
)

# ISRG Root X2 self-signed trust anchor.
ROOT_DER_B64 = (
    "MIICGzCCAaGgAwIBAgIQQdKd0XLq7qeAwSxs6S+HUjAKBggqhkjOPQQDAzBPMQsw"
    "CQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJuZXQgU2VjdXJpdHkgUmVzZWFyY2gg"
    "R3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBYMjAeFw0yMDA5MDQwMDAwMDBaFw00"
    "MDA5MTcxNjAwMDBaME8xCzAJBgNVBAYTAlVTMSkwJwYDVQQKEyBJbnRlcm5ldCBT"
    "ZWN1cml0eSBSZXNlYXJjaCBHcm91cDEVMBMGA1UEAxMMSVNSRyBSb290IFgyMHYw"
    "EAYHKoZIzj0CAQYFK4EEACIDYgAEzZvVn4CDCuwJSvMWSj5cz3es3mcFDR0HttwW"
    "+1qLFNvicWDEukWVEYmO6gbf9yoWHKS5xcUy4APgHoIYOIvXRdgKam7mAHf7AlF9"
    "ItgKbppbd9/w+kHsOdx1ymgHDB/qo0IwQDAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0T"
    "AQH/BAUwAwEB/zAdBgNVHQ4EFgQUfEKWrt5LSDv6kviejM9ti6lyN5UwCgYIKoZI"
    "zj0EAwMDaAAwZQIwe3lORlCEwkSHRhtFcP9Ymd70/aTSVaYgLXTWNLxBo1BfASdW"
    "tL4ndQavEi51mI38AjEAi/V3bNTIZargCyzuFJ0nN6T5U6VR5CmD1/iQMVtCnwr1"
    "/q4AaOeMSQ+2b1tbFfLn"
)


def chain_ders():
    """Decode and return the embedded chain DER certificates (leaf first)."""
    return [base64.b64decode(item, validate=True) for item in CHAIN_DER_B64]


def root_der():
    """Decode and return the embedded root anchor DER certificate."""
    return base64.b64decode(ROOT_DER_B64, validate=True)
