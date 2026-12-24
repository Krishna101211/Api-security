"""Database connection and the two tables this project needs."""

from sqlalchemy import ForeignKey, Integer, String, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

DATABASE_URL = "sqlite:///./shortener.db"

# check_same_thread=False: FastAPI handles requests in several threads,
# and SQLite needs this setting to allow that.
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine)


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(30), unique=True, index=True)
    # Only the hash is stored, never the password. See app/auth.py.
    password_hash: Mapped[str] = mapped_column(String(200))


class ShortURL(Base):
    __tablename__ = "short_urls"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # unique: the database refuses duplicate codes. index: fast lookups.
    short_code: Mapped[str] = mapped_column(String(10), unique=True, index=True)
    original_url: Mapped[str] = mapped_column(String(2048))
    clicks: Mapped[int] = mapped_column(Integer, default=0)
    # The user who created the link. Only they may see its details or delete it.
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)


def get_db():
    """Give each request its own database session and always close it."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
