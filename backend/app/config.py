from pydantic_settings import BaseSettings
from functools import lru_cache


class Settings(BaseSettings):
    SECRET_KEY: str = "cyber-sec-key-change-in-production-2024"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    DATABASE_URL: str = "sqlite:///./cyber_analyzer.db"
    OPENAI_API_KEY: str = ""
    MODEL_PATH: str = "ml_model/model.pkl"
    VECTORIZER_PATH: str = "ml_model/vectorizer.pkl"

    class Config:
        env_file = ".env"


@lru_cache()
def get_settings():
    return Settings()
