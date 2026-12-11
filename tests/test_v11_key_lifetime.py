"""Pin the source-level evidence for the frozen v1.1 key lifetime."""

from pathlib import Path

from tests.test_v1_cp3 import production_function


def test_v11_keygen_belongs_to_boot():
    source = Path(__file__).resolve().parents[1] / "firmware" / "src"
    worker = (source / "mlkem_session.c").read_text()
    main = (source / "main.c").read_text()
    body = production_function(worker, "crypto_worker")
    assert body.index("pqble_mlkem_keypair_derand(") < body.index("for (;;)")
    assert worker.count("pqble_mlkem_keypair_derand(") == 1
    for callback in ("connected", "disconnected"):
        assert "pq_mlkem_session_init(" not in production_function(main, callback)
