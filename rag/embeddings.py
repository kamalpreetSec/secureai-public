from sentence_transformers import SentenceTransformer

MODEL_PATH = "/var/lib/secureai-rag/models/minilm"


class EmbeddingService:

    def __init__(self):

        self.model = SentenceTransformer(
            MODEL_PATH,
            local_files_only=True
        )

    def generate_embedding(self, text: str):

        embedding = self.model.encode(
            text,
            normalize_embeddings=True
        )

        return embedding.tolist()


embedding_service = EmbeddingService()
