
from typer.testing import CliRunner

from pyshare.localization.retrieval.candidates import select_patch_absent
from pyshare.localization.retrieval.embedding import OpenAICompatibleEmbeddingBackend
from pyshare.localization.code.function_parser import parse_repo
from pyshare.localization.code.function_parser import parse_repository
from pyshare.localization.sources.metadata import download_patch
from pyshare.localization.sources.repositories import github_repo_url_from_reference

runner = CliRunner()


def test_parse_repo_extracts_python_functions():
    funcs = parse_repo("tests/fixtures/sample_app")

    qualnames = {func["qualname"] for func in funcs}

    assert {"main", "public_api", "unused_api", "Client.fetch"} <= qualnames


def test_hybrid_retrieval_uses_embedding_signal(monkeypatch):
    functions = parse_repository("tests/fixtures/sample_app")
    fetch_id = next(item.identity for item in functions if item.qualname == "Client.fetch")

    monkeypatch.setattr(
        "pyshare.localization.retrieval.candidates.lexical_scores",
        lambda description, items: {item.identity: 0.0 for item in items},
    )
    monkeypatch.setattr(
        "pyshare.localization.retrieval.candidates.embedding_scores",
        lambda description, items: (
            {
                item.identity: 0.95 if item.identity == fetch_id else 0.05
                for item in items
            },
            "test-light-model",
        ),
    )

    selection = select_patch_absent(
        "credentials escape across a redirected secure connection",
        functions,
        pool_size=4,
        use_embeddings=True,
    )

    assert selection.candidates[0].qualname == "Client.fetch"
    assert selection.embedding_model == "test-light-model"
    assert selection.embedding_status == "used"
    assert selection.relevance_scores[fetch_id] == 1.0
    assert selection.relevance_scores[fetch_id] > selection.relevance_scores[
        next(item.identity for item in functions if item.qualname == "main")
    ]


def test_embedding_failure_falls_back_to_bm25(monkeypatch):
    functions = parse_repository("tests/fixtures/sample_app")

    def fail_embedding(description, items):
        raise RuntimeError("model unavailable")

    monkeypatch.setattr(
        "pyshare.localization.retrieval.candidates.embedding_scores",
        fail_embedding,
    )

    selection = select_patch_absent(
        "request fetch url using requests get",
        functions,
        use_embeddings=True,
    )

    assert selection.candidates[0].qualname == "Client.fetch"
    assert selection.embedding_scores == {}
    assert selection.embedding_status == "fallback: model unavailable"


def test_local_embedding_backend_batches_and_orders_vectors(monkeypatch):
    captured = {}

    class Response:
        status_code = 200
        text = ""

        @staticmethod
        def json():
            return {
                "data": [
                    {"index": 1, "embedding": [0.0, 1.0]},
                    {"index": 0, "embedding": [1.0, 0.0]},
                ]
            }

    monkeypatch.setattr(
        "pyshare.localization.retrieval.embedding.settings.local_embedding_api_key",
        "test-key",
    )
    monkeypatch.setattr(
        "pyshare.localization.retrieval.embedding.settings.local_embedding_base_url",
        "https://quatmo-api.iahn.hanoi.vn/v1",
    )

    def fake_post(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return Response()

    monkeypatch.setattr("pyshare.localization.retrieval.embedding.requests.post", fake_post)

    backend = OpenAICompatibleEmbeddingBackend(
        model_name="qwen3-embedding",
        api_key="test-key",
        base_url="https://quatmo-api.iahn.hanoi.vn/v1",
        provider_name="local",
    )
    vectors = backend.embed(["query", "function"])

    assert vectors == [[1.0, 0.0], [0.0, 1.0]]
    assert captured["url"] == "https://quatmo-api.iahn.hanoi.vn/v1/embeddings"
    assert captured["headers"]["Authorization"] == "Bearer test-key"
    assert captured["json"]["input"] == ["query", "function"]
    assert captured["json"]["model"] == "qwen3-embedding"


def test_github_repo_url_from_reference_normalizes_commit_url():
    assert (
        github_repo_url_from_reference("https://github.com/psf/requests/commit/abc123")
        == "https://github.com/psf/requests.git"
    )


def test_download_patch_uses_github_patch_endpoint(monkeypatch):
    requested_urls = []

    class Response:
        status_code = 200
        text = "@@ -1 +1 @@\n-old\n+new\n"

    def fake_get(url, **kwargs):
        requested_urls.append(url)
        return Response()

    monkeypatch.setattr("pyshare.localization.sources.metadata.requests.get", fake_get)

    downloaded = download_patch("https://github.com/example/project/commit/abc123")

    assert downloaded is not None
    assert downloaded[1].endswith("/commit/abc123.patch")
    assert requested_urls == ["https://github.com/example/project/commit/abc123.patch"]


