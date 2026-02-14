
"""
================================================================================
ПРОЕКТ: Система аутентификации и авторизации (FastAPI + SQLAlchemy)
================================================================================
"""
import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Dict, Any
import bcrypt
import jwt
from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field, EmailStr, ConfigDict, field_validator, field_serializer
from pydantic_settings import BaseSettings
from sqlalchemy import (
    Column, Integer, String, Boolean, DateTime, ForeignKey, Table,
    select, Index
)
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine, async_sessionmaker
from sqlalchemy.orm import declarative_base, relationship, joinedload


# ---------- НАСТРОЙКИ ----------
class Settings(BaseSettings):
    SECRET_KEY: str
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    DATABASE_URL: str = "sqlite+aiosqlite:///./test.db"
    CORS_ORIGINS: List[str] = ["*"]
    RATE_LIMIT_ENABLED: bool = False
    RATE_LIMIT_REQUESTS: int = 5
    RATE_LIMIT_PERIOD: int = 60

    model_config = ConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )


settings = Settings()

# ---------- БД ----------
engine = create_async_engine(settings.DATABASE_URL, echo=False)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False)
Base = declarative_base()

# Таблица связи пользователей и ролей (many-to-many)
user_roles = Table(
    'user_roles',
    Base.metadata,
    Column('user_id', Integer, ForeignKey('users.id', ondelete='CASCADE'), primary_key=True),
    Column('role_id', Integer, ForeignKey('roles.id', ondelete='CASCADE'), primary_key=True),
    Index('ix_user_roles_user_id', 'user_id'),
    Index('ix_user_roles_role_id', 'role_id')
)


class User(Base):
    __tablename__ = 'users'
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    first_name = Column(String(100))
    last_name = Column(String(100))
    middle_name = Column(String(100))
    is_active = Column(Boolean, default=True)
    is_deleted = Column(Boolean, default=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc),
                        onupdate=lambda: datetime.now(timezone.utc))

    roles = relationship("Role", secondary=user_roles, back_populates="users")


class Role(Base):
    __tablename__ = 'roles'
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(50), unique=True, nullable=False)
    description = Column(String(255))
    is_system = Column(Boolean, default=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    users = relationship("User", secondary=user_roles, back_populates="roles")
    permissions = relationship("AccessRoleRule", back_populates="role")


class BusinessElement(Base):
    __tablename__ = 'business_elements'
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, nullable=False)
    description = Column(String(255))

    permissions = relationship("AccessRoleRule", back_populates="element")


class AccessRoleRule(Base):
    __tablename__ = 'access_roles_rules'
    id = Column(Integer, primary_key=True, index=True)
    role_id = Column(Integer, ForeignKey('roles.id', ondelete='CASCADE'), nullable=False)
    element_id = Column(Integer, ForeignKey('business_elements.id', ondelete='CASCADE'), nullable=False)

    read_permission = Column(Boolean, default=False)
    update_permission = Column(Boolean, default=False)
    delete_permission = Column(Boolean, default=False)
    read_all_permission = Column(Boolean, default=False)
    update_all_permission = Column(Boolean, default=False)
    delete_all_permission = Column(Boolean, default=False)
    create_permission = Column(Boolean, default=False)

    role = relationship("Role", back_populates="permissions")
    element = relationship("BusinessElement", back_populates="permissions")

    __table_args__ = (
        Index('ix_access_roles_rules_role_id', 'role_id'),
        Index('ix_access_roles_rules_element_id', 'element_id'),
    )


# ---------- МОДЕЛЬ ДЛЯ ЧЁРНОГО СПИСКА ТОКЕНОВ ----------
class BlacklistedToken(Base):
    __tablename__ = 'blacklisted_tokens'
    id = Column(Integer, primary_key=True)
    token = Column(String(512), unique=True, nullable=False, index=True)
    expires_at = Column(DateTime, nullable=True)
    blacklisted_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


# ---------- ЗАВИСИМОСТИ БД ----------
async def get_db() -> AsyncSession:
    async with AsyncSessionLocal() as session:
        yield session


# ---------- ХЕШИРОВАНИЕ ----------
def hash_password(password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))


# ---------- JWT ----------
def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def decode_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        return payload
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Неверный или истекший токен")


# ---------- КАСТОМНЫЙ HTTP BEARER (ВОЗВРАЩАЕТ 401, А НЕ 403) ----------
class CustomHTTPBearer(HTTPBearer):
    async def __call__(self, request: Request) -> Optional[HTTPAuthorizationCredentials]:
        try:
            return await super().__call__(request)
        except HTTPException as exc:
            if exc.status_code == 403:
                raise HTTPException(status_code=401, detail="Not authenticated")
            raise


security = CustomHTTPBearer()


# ---------- ТЕКУЩИЙ ПОЛЬЗОВАТЕЛЬ С ПРОВЕРКОЙ BLACKLIST ----------
async def get_current_user(
        credentials: HTTPAuthorizationCredentials = Depends(security),
        db: AsyncSession = Depends(get_db)
) -> User:
    token = credentials.credentials

    # 1. Проверка подписи и срока действия
    payload = decode_token(token)
    user_id: int = payload.get("sub")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token")

    # 2. Проверка, не отозван ли токен
    blacklisted = await db.execute(
        select(BlacklistedToken).where(BlacklistedToken.token == token)
    )
    if blacklisted.scalar_one_or_none():
        raise HTTPException(status_code=401, detail="Token has been revoked")

    # 3. Получение пользователя из БД
    result = await db.execute(
        select(User).options(joinedload(User.roles))
        .where(User.id == user_id, User.is_active == True, User.is_deleted == False)
    )
    user = result.unique().scalar_one_or_none()
    if not user:
        raise HTTPException(status_code=401, detail="Пользователь не найден или деактивирован")
    return user


# ---------- ПРОВЕРКА ПРАВ ДОСТУПА (АВТОРИЗАЦИЯ) ----------
class PermissionCheck:
    """Универсальная зависимость для проверки прав."""

    def __init__(self, resource: str, action: str, object_id: Optional[int] = None):
        self.resource = resource
        self.action = action
        self.object_id = object_id

    async def __call__(self, user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
        # Супер-администратор имеет все права
        if any(role.name == 'super_admin' for role in user.roles):
            return user

        # Получаем business_element
        elem_res = await db.execute(
            select(BusinessElement).where(BusinessElement.name == self.resource)
        )
        element = elem_res.scalar_one_or_none()
        if not element:
            raise HTTPException(403, f"Ресурс '{self.resource}' не найден")

        # Роли пользователя
        role_ids = [role.id for role in user.roles]
        if not role_ids:
            raise HTTPException(403, "У пользователя нет ролей")

        # Правила для этих ролей и данного элемента
        rule_res = await db.execute(
            select(AccessRoleRule).where(
                AccessRoleRule.role_id.in_(role_ids),
                AccessRoleRule.element_id == element.id
            )
        )
        rules = rule_res.scalars().all()
        if not rules:
            raise HTTPException(403, "Нет правил доступа для данного ресурса")

        action_map = {
            'create': ('create_permission', None),
            'read': ('read_permission', 'read_all_permission'),
            'update': ('update_permission', 'update_all_permission'),
            'delete': ('delete_permission', 'delete_all_permission')
        }

        if self.action not in action_map:
            raise HTTPException(403, f"Неизвестное действие '{self.action}'")

        own_perm, all_perm = action_map[self.action]

        for rule in rules:
            if self.action == 'create':
                if getattr(rule, 'create_permission'):
                    return user
            else:
                if getattr(rule, all_perm):
                    return user
                if getattr(rule, own_perm):
                    if self.object_id is not None:
                        await self._check_owner(self.object_id, user.id)
                    return user

        raise HTTPException(403, "Доступ запрещён")

    async def _check_owner(self, object_id: int, user_id: int):
        """Проверка принадлежности объекта текущему пользователю."""
        owner_id = None
        if self.resource == 'post':
            post = mock_posts_db.get(object_id)
            if not post:
                raise HTTPException(404, "Пост не найден")
            owner_id = post['owner_id']
        elif self.resource == 'comment':
            comment = mock_comments_db.get(object_id)
            if not comment:
                raise HTTPException(404, "Комментарий не найден")
            owner_id = comment['owner_id']
        else:
            raise HTTPException(403, "Проверка владельца для данного ресурса не поддерживается")
        if owner_id != user_id:
            raise HTTPException(403, "Вы не являетесь владельцем этого объекта")


def permission_with_obj(resource: str, action: str):
    """Зависимость для передачи object_id из пути."""
    def dependency(object_id: int):
        return PermissionCheck(resource, action, object_id)
    return dependency


# ---------- СХЕМЫ Pydantic ----------
class UserRegister(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=8)
    password_confirmation: str
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    middle_name: Optional[str] = None

    @field_validator('password_confirmation')
    def passwords_match(cls, v, info):
        if 'password' in info.data and v != info.data['password']:
            raise ValueError('Пароли не совпадают')
        return v


class UserLogin(BaseModel):
    email: EmailStr
    password: str


class UserUpdate(BaseModel):
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    middle_name: Optional[str] = None
    password: Optional[str] = Field(None, min_length=8)


class UserResponse(BaseModel):
    id: int
    email: str
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    middle_name: Optional[str] = None
    is_active: bool
    roles: List[str] = []
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)

    @field_serializer('roles')
    def serialize_roles(self, roles: List[Any]) -> List[str]:
        # Если пришёл список объектов Role, преобразуем в список имён
        if roles and hasattr(roles[0], 'name'):
            return [r.name for r in roles]
        return roles


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_at: datetime
    user: UserResponse


# Админские схемы
class RoleCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=50)
    description: Optional[str] = None


class RoleOut(BaseModel):
    id: int
    name: str
    description: Optional[str]
    is_system: bool
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)


class BusinessElementCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=100)
    description: Optional[str] = None


class BusinessElementOut(BaseModel):
    id: int
    name: str
    description: Optional[str]
    model_config = ConfigDict(from_attributes=True)


class PermissionRuleCreate(BaseModel):
    role_name: str
    element_name: str
    read_permission: bool = False
    read_all_permission: bool = False
    create_permission: bool = False
    update_permission: bool = False
    update_all_permission: bool = False
    delete_permission: bool = False
    delete_all_permission: bool = False


class PermissionRuleUpdate(BaseModel):
    read_permission: Optional[bool] = None
    read_all_permission: Optional[bool] = None
    create_permission: Optional[bool] = None
    update_permission: Optional[bool] = None
    update_all_permission: Optional[bool] = None
    delete_permission: Optional[bool] = None
    delete_all_permission: Optional[bool] = None


class PermissionRuleOut(BaseModel):
    id: int
    role_name: str
    element_name: str
    read_permission: bool
    read_all_permission: bool
    create_permission: bool
    update_permission: bool
    update_all_permission: bool
    delete_permission: bool
    delete_all_permission: bool

    model_config = ConfigDict(from_attributes=True)


class RoleAssign(BaseModel):
    role_name: str


# Схемы для мок‑объектов
class PostCreate(BaseModel):
    title: str
    content: str


class PostOut(BaseModel):
    id: int
    title: str
    content: str
    owner_id: int


class CommentCreate(BaseModel):
    post_id: int
    text: str


class CommentOut(BaseModel):
    id: int
    post_id: int
    text: str
    owner_id: int


# ---------- МОК‑ОБЪЕКТЫ С ASYNCIO.LOCK ----------
mock_posts_db: Dict[int, dict] = {
    1: {"id": 1, "title": "Первая статья", "content": "Содержание первой статьи", "owner_id": 1},
    2: {"id": 2, "title": "Вторая статья", "content": "Содержание второй статьи", "owner_id": 2},
}
mock_comments_db: Dict[int, dict] = {
    1: {"id": 1, "post_id": 1, "text": "Отличная статья!", "owner_id": 2},
    2: {"id": 2, "post_id": 2, "text": "Спасибо за информацию!", "owner_id": 1},
}
_next_post_id = 3
_next_comment_id = 3
_mock_lock = asyncio.Lock()


# ---------- ИНИЦИАЛИЗАЦИЯ БД И ТЕСТОВЫХ ДАННЫХ ----------
async def init_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as db:
        # Проверяем наличие системных ролей
        result = await db.execute(select(Role).where(Role.name == "super_admin"))
        if result.scalar_one_or_none():
            return

        # Роли
        roles = [
            Role(name="super_admin", description="Супер администратор", is_system=True),
            Role(name="admin", description="Администратор", is_system=True),
            Role(name="moderator", description="Модератор", is_system=True),
            Role(name="author", description="Автор", is_system=True),
            Role(name="user", description="Обычный пользователь", is_system=True),
        ]
        db.add_all(roles)
        await db.flush()

        # Бизнес-элементы
        elements = [
            BusinessElement(name="post", description="Статьи"),
            BusinessElement(name="comment", description="Комментарии"),
            BusinessElement(name="user", description="Пользователи"),
            BusinessElement(name="role", description="Роли"),
            BusinessElement(name="access_rule", description="Правила доступа"),
        ]
        db.add_all(elements)
        await db.flush()

        # Права для роли user
        user_role = next(r for r in roles if r.name == "user")
        post_elem = next(e for e in elements if e.name == "post")
        comment_elem = next(e for e in elements if e.name == "comment")

        db.add(AccessRoleRule(
            role_id=user_role.id,
            element_id=post_elem.id,
            read_all_permission=True,
            create_permission=False,
            update_permission=False,
            delete_permission=False
        ))
        db.add(AccessRoleRule(
            role_id=user_role.id,
            element_id=comment_elem.id,
            read_all_permission=True,
            create_permission=True,
            update_permission=True,
            delete_permission=True
        ))

        # Права для admin
        admin_role = next(r for r in roles if r.name == "admin")
        user_elem = next(e for e in elements if e.name == "user")
        role_elem = next(e for e in elements if e.name == "role")
        access_rule_elem = next(e for e in elements if e.name == "access_rule")

        db.add(AccessRoleRule(
            role_id=admin_role.id,
            element_id=user_elem.id,
            read_all_permission=True,
            update_all_permission=True,
            delete_all_permission=True,
            create_permission=True
        ))
        db.add(AccessRoleRule(
            role_id=admin_role.id,
            element_id=role_elem.id,
            read_all_permission=True,
            create_permission=True
        ))
        db.add(AccessRoleRule(
            role_id=admin_role.id,
            element_id=access_rule_elem.id,
            read_all_permission=True,
            create_permission=True,
            update_all_permission=True,
            delete_all_permission=True
        ))

        # Тестовый супер-администратор
        admin_pwd = hash_password("Admin123!")
        admin_user = User(
            email="admin@example.com",
            password_hash=admin_pwd,
            first_name="Супер",
            last_name="Админ",
            middle_name=None,
            is_active=True,
            roles=[admin_role, roles[0]]  # admin + super_admin
        )
        db.add(admin_user)

        # Тестовый обычный пользователь
        user_pwd = hash_password("User123!")
        normal_user = User(
            email="user@example.com",
            password_hash=user_pwd,
            first_name="Обычный",
            last_name="Пользователь",
            middle_name=None,
            is_active=True,
            roles=[user_role]
        )
        db.add(normal_user)

        await db.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield
    await engine.dispose()


# ---------- СОЗДАНИЕ FASTAPI ПРИЛОЖЕНИЯ ----------
app = FastAPI(
    title="Full Auth System",
    description="Аутентификация + авторизация (RBAC + объектный уровень)",
    version="3.2.0",
    lifespan=lifespan
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------- ПРОСТОЙ RATE LIMITER (IN-MEMORY) ----------
if settings.RATE_LIMIT_ENABLED:
    from collections import defaultdict
    from time import time

    rate_limit_storage = defaultdict(list)

    @app.middleware("http")
    async def rate_limit_middleware(request: Request, call_next):
        client = request.client.host
        now = time()
        rate_limit_storage[client] = [t for t in rate_limit_storage[client] if t > now - settings.RATE_LIMIT_PERIOD]
        if len(rate_limit_storage[client]) >= settings.RATE_LIMIT_REQUESTS:
            raise HTTPException(status_code=429, detail="Слишком много запросов")
        rate_limit_storage[client].append(now)
        return await call_next(request)


# ---------- ЭНДПОИНТЫ ----------

# Публичные
@app.get("/")
async def root():
    return {"message": "Auth System v3", "status": "OK"}


@app.post("/api/auth/register", response_model=UserResponse)
async def register(user_data: UserRegister, db: AsyncSession = Depends(get_db)):
    # Проверка существующего пользователя
    existing = await db.execute(select(User).where(User.email == user_data.email))
    if existing.scalar_one_or_none():
        raise HTTPException(400, "Пользователь с таким email уже зарегистрирован")

    # Получение роли "user"
    role_res = await db.execute(select(Role).where(Role.name == "user"))
    user_role = role_res.scalar_one_or_none()
    if not user_role:
        raise HTTPException(500, "Системная роль 'user' не найдена")

    # Создание пользователя
    new_user = User(
        email=user_data.email,
        password_hash=hash_password(user_data.password),
        first_name=user_data.first_name,
        last_name=user_data.last_name,
        middle_name=user_data.middle_name,
        is_active=True,
        roles=[user_role]
    )
    db.add(new_user)
    await db.commit()

    # ⚠️ ВАЖНО: после коммита нужно заново загрузить пользователя с ролями
    # Делаем отдельный запрос с joinedload, чтобы роли были сразу загружены
    result = await db.execute(
        select(User)
        .options(joinedload(User.roles))
        .where(User.id == new_user.id)
    )
    new_user_with_roles = result.unique().scalar_one()

    # Формируем ответ
    return UserResponse(
        id=new_user_with_roles.id,
        email=new_user_with_roles.email,
        first_name=new_user_with_roles.first_name,
        last_name=new_user_with_roles.last_name,
        middle_name=new_user_with_roles.middle_name,
        is_active=new_user_with_roles.is_active,
        roles=[role.name for role in new_user_with_roles.roles],
        created_at=new_user_with_roles.created_at
    )


@app.post("/api/auth/login", response_model=TokenResponse)
async def login(login_data: UserLogin, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(User).options(joinedload(User.roles)).where(User.email == login_data.email)
    )
    user = result.unique().scalar_one_or_none()
    if not user or not verify_password(login_data.password, user.password_hash):
        raise HTTPException(401, "Неверный email или пароль")
    if not user.is_active or user.is_deleted:
        raise HTTPException(400, "Учетная запись деактивирована")

    access_token = create_access_token(data={"sub": str(user.id)})
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

    # Явное создание UserResponse с преобразованием ролей в строки
    user_response = UserResponse(
        id=user.id,
        email=user.email,
        first_name=user.first_name,
        last_name=user.last_name,
        middle_name=user.middle_name,
        is_active=user.is_active,
        roles=[role.name for role in user.roles],
        created_at=user.created_at
    )

    return TokenResponse(
        access_token=access_token,
        expires_at=expires_at,
        user=user_response
    )


@app.post("/api/auth/logout")
async def logout(
        credentials: HTTPAuthorizationCredentials = Depends(security),
        db: AsyncSession = Depends(get_db)
):
    token = credentials.credentials
    try:
        payload = decode_token(token)
        exp = payload.get("exp")
        exp_dt = datetime.fromtimestamp(exp, tz=timezone.utc) if exp else None
    except HTTPException:
        return {"message": "Already logged out or invalid token"}

    blacklisted = BlacklistedToken(token=token, expires_at=exp_dt)
    db.add(blacklisted)
    await db.commit()
    return {"message": "Successfully logged out"}


# @app.get("/api/auth/me", response_model=UserResponse)
# async def get_me(current_user: User = Depends(get_current_user)):
#     return current_user


# @app.get("/api/auth/me", response_model=UserResponse)
# async def get_me(current_user: User = Depends(get_current_user)):
#     try:
#         # Попробуем явно создать UserResponse, чтобы поймать ошибку
#         response = UserResponse(
#             id=current_user.id,
#             email=current_user.email,
#             first_name=current_user.first_name,
#             last_name=current_user.last_name,
#             middle_name=current_user.middle_name,
#             is_active=current_user.is_active,
#             roles=[role.name for role in current_user.roles],
#             created_at=current_user.created_at
#         )
#         return response
#     except Exception as e:
#         print("=" * 50)
#         print("ОШИБКА В /api/auth/me:")
#         import traceback
#         traceback.print_exc()
#         print("=" * 50)
#         raise HTTPException(status_code=500, detail=f"Internal error: {str(e)}")

@app.get("/api/auth/me", response_model=UserResponse)
async def get_me(current_user: User = Depends(get_current_user)):
    try:
        print("🔍 Формируем ответ для пользователя:", current_user.email)
        print("🔍 Роли пользователя:", [role.name for role in current_user.roles])

        response_data = UserResponse(
            id=current_user.id,
            email=current_user.email,
            first_name=current_user.first_name,
            last_name=current_user.last_name,
            middle_name=current_user.middle_name,
            is_active=current_user.is_active,
            roles=[role.name for role in current_user.roles],
            created_at=current_user.created_at
        )
        print("✅ Ответ сформирован успешно")
        return response_data
    except Exception as e:
        print("❌ ОШИБКА ПРИ ФОРМИРОВАНИИ ОТВЕТА:")
        import traceback
        traceback.print_exc()
        raise HTTPException(status_code=500, detail=f"Internal error: {str(e)}")

@app.put("/api/auth/me", response_model=UserResponse)
async def update_me(
        update_data: UserUpdate,
        current_user: User = Depends(get_current_user),
        db: AsyncSession = Depends(get_db)
):
    # Обновляем только переданные поля
    if update_data.first_name is not None:
        current_user.first_name = update_data.first_name
    if update_data.last_name is not None:
        current_user.last_name = update_data.last_name
    if update_data.middle_name is not None:
        current_user.middle_name = update_data.middle_name
    if update_data.password is not None:
        current_user.password_hash = hash_password(update_data.password)

    current_user.updated_at = datetime.now(timezone.utc)
    await db.commit()
    await db.refresh(current_user)

    # Явно формируем ответ с преобразованием ролей в строки
    return UserResponse(
        id=current_user.id,
        email=current_user.email,
        first_name=current_user.first_name,
        last_name=current_user.last_name,
        middle_name=current_user.middle_name,
        is_active=current_user.is_active,
        roles=[role.name for role in current_user.roles],
        created_at=current_user.created_at
    )

@app.delete("/api/auth/me")
async def delete_me(
        current_user: User = Depends(get_current_user),
        db: AsyncSession = Depends(get_db)
):
    current_user.is_active = False
    current_user.is_deleted = True
    current_user.updated_at = datetime.now(timezone.utc)
    await db.commit()
    return {"message": "Аккаунт успешно удален"}


# ---------- МОК‑РЕСУРСЫ С ПОЛНОЙ ПРОВЕРКОЙ ПРАВ ----------
@app.get("/api/posts", response_model=List[PostOut])
async def get_posts(
        user: User = Depends(PermissionCheck("post", "read")),
        db: AsyncSession = Depends(get_db)
):
    """Возвращает все посты, если есть read_all_permission, иначе только свои."""
    elem_res = await db.execute(select(BusinessElement).where(BusinessElement.name == "post"))
    element = elem_res.scalar_one()
    role_ids = [r.id for r in user.roles]
    rule_res = await db.execute(
        select(AccessRoleRule).where(
            AccessRoleRule.role_id.in_(role_ids),
            AccessRoleRule.element_id == element.id
        )
    )
    rules = rule_res.scalars().all()
    has_read_all = any(r.read_all_permission for r in rules)

    if has_read_all:
        return list(mock_posts_db.values())
    else:
        return [p for p in mock_posts_db.values() if p['owner_id'] == user.id]


@app.get("/api/posts/{post_id}", response_model=PostOut)
async def get_post(
        post_id: int,
        user: User = Depends(permission_with_obj("post", "read"))
):
    post = mock_posts_db.get(post_id)
    if not post:
        raise HTTPException(404, "Пост не найден")
    return post


@app.post("/api/posts", response_model=PostOut, status_code=201)
async def create_post(
        post_data: PostCreate,
        user: User = Depends(PermissionCheck("post", "create")),
):
    global _next_post_id
    async with _mock_lock:
        new_id = _next_post_id
        _next_post_id += 1
        new_post = {
            "id": new_id,
            "title": post_data.title,
            "content": post_data.content,
            "owner_id": user.id
        }
        mock_posts_db[new_id] = new_post
    return new_post


@app.put("/api/posts/{post_id}", response_model=PostOut)
async def update_post(
        post_id: int,
        post_data: PostCreate,
        user: User = Depends(permission_with_obj("post", "update"))
):
    async with _mock_lock:
        post = mock_posts_db.get(post_id)
        if not post:
            raise HTTPException(404, "Пост не найден")
        post.update(post_data.model_dump())
    return post


@app.delete("/api/posts/{post_id}")
async def delete_post(
        post_id: int,
        user: User = Depends(permission_with_obj("post", "delete"))
):
    async with _mock_lock:
        if post_id not in mock_posts_db:
            raise HTTPException(404, "Пост не найден")
        del mock_posts_db[post_id]
    return {"message": "Пост удален"}


@app.get("/api/comments", response_model=List[CommentOut])
async def get_comments(
        user: User = Depends(PermissionCheck("comment", "read")),
        db: AsyncSession = Depends(get_db)
):
    """Возвращает все комментарии, если есть read_all_permission, иначе только свои."""
    elem_res = await db.execute(select(BusinessElement).where(BusinessElement.name == "comment"))
    element = elem_res.scalar_one()
    role_ids = [r.id for r in user.roles]
    rule_res = await db.execute(
        select(AccessRoleRule).where(
            AccessRoleRule.role_id.in_(role_ids),
            AccessRoleRule.element_id == element.id
        )
    )
    rules = rule_res.scalars().all()
    has_read_all = any(r.read_all_permission for r in rules)

    if has_read_all:
        return list(mock_comments_db.values())
    else:
        return [c for c in mock_comments_db.values() if c['owner_id'] == user.id]


@app.get("/api/comments/{comment_id}", response_model=CommentOut)
async def get_comment(
        comment_id: int,
        user: User = Depends(permission_with_obj("comment", "read"))
):
    comment = mock_comments_db.get(comment_id)
    if not comment:
        raise HTTPException(404, "Комментарий не найден")
    return comment


@app.post("/api/comments", response_model=CommentOut, status_code=201)
async def create_comment(
        comment_data: CommentCreate,
        user: User = Depends(PermissionCheck("comment", "create"))
):
    global _next_comment_id
    async with _mock_lock:
        new_id = _next_comment_id
        _next_comment_id += 1
        new_comment = {
            "id": new_id,
            "post_id": comment_data.post_id,
            "text": comment_data.text,
            "owner_id": user.id
        }
        mock_comments_db[new_id] = new_comment
    return new_comment


@app.put("/api/comments/{comment_id}", response_model=CommentOut)
async def update_comment(
        comment_id: int,
        comment_data: CommentCreate,
        user: User = Depends(permission_with_obj("comment", "update"))
):
    async with _mock_lock:
        comment = mock_comments_db.get(comment_id)
        if not comment:
            raise HTTPException(404, "Комментарий не найден")
        comment.update(comment_data.model_dump())
    return comment


@app.delete("/api/comments/{comment_id}")
async def delete_comment(
        comment_id: int,
        user: User = Depends(permission_with_obj("comment", "delete"))
):
    async with _mock_lock:
        if comment_id not in mock_comments_db:
            raise HTTPException(404, "Комментарий не найден")
        del mock_comments_db[comment_id]
    return {"message": "Комментарий удален"}


# ---------- АДМИНИСТРАТИВНЫЕ ЭНДПОИНТЫ ----------
async def require_super_admin(user: User = Depends(get_current_user)):
    if not any(role.name == 'super_admin' for role in user.roles):
        raise HTTPException(403, "Требуется роль супер-администратора")
    return user


@app.get("/api/admin/users", response_model=List[UserResponse])
async def get_all_users(
        admin: User = Depends(require_super_admin),
        db: AsyncSession = Depends(get_db)
):
    result = await db.execute(
        select(User).options(joinedload(User.roles)).where(User.is_deleted == False)
    )
    users = result.unique().scalars().all()

    # Ручное преобразование каждого пользователя в UserResponse
    return [
        UserResponse(
            id=user.id,
            email=user.email,
            first_name=user.first_name,
            last_name=user.last_name,
            middle_name=user.middle_name,
            is_active=user.is_active,
            roles=[role.name for role in user.roles],
            created_at=user.created_at
        )
        for user in users
    ]


@app.get("/api/admin/roles", response_model=List[RoleOut])
async def get_roles(
        admin: User = Depends(require_super_admin),
        db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(Role))
    return result.scalars().all()


@app.post("/api/admin/roles", status_code=201, response_model=RoleOut)
async def create_role(
        role_data: RoleCreate,
        admin: User = Depends(require_super_admin),
        db: AsyncSession = Depends(get_db)
):
    exists = await db.execute(select(Role).where(Role.name == role_data.name))
    if exists.scalar_one_or_none():
        raise HTTPException(400, "Роль с таким именем уже существует")

    new_role = Role(name=role_data.name, description=role_data.description, is_system=False)
    db.add(new_role)
    await db.commit()
    await db.refresh(new_role)
    return new_role


@app.delete("/api/admin/roles/{role_id}")
async def delete_role(
        role_id: int,
        admin: User = Depends(require_super_admin),
        db: AsyncSession = Depends(get_db)
):
    role = await db.get(Role, role_id)
    if not role:
        raise HTTPException(404, "Роль не найдена")
    if role.is_system:
        raise HTTPException(400, "Нельзя удалить системную роль")
    await db.delete(role)
    await db.commit()
    return {"message": "Роль удалена"}


@app.get("/api/admin/business-elements", response_model=List[BusinessElementOut])
async def get_business_elements(
        admin: User = Depends(require_super_admin),
        db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(BusinessElement))
    return result.scalars().all()


@app.post("/api/admin/business-elements", status_code=201, response_model=BusinessElementOut)
async def create_business_element(
        element_data: BusinessElementCreate,
        admin: User = Depends(require_super_admin),
        db: AsyncSession = Depends(get_db)
):
    exists = await db.execute(select(BusinessElement).where(BusinessElement.name == element_data.name))
    if exists.scalar_one_or_none():
        raise HTTPException(400, "Элемент с таким именем уже существует")

    new_elem = BusinessElement(name=element_data.name, description=element_data.description)
    db.add(new_elem)
    await db.commit()
    await db.refresh(new_elem)
    return new_elem


# ---------- УПРАВЛЕНИЕ ПРАВИЛАМИ ДОСТУПА (доступно администратору) ----------
@app.get("/api/admin/permissions", response_model=List[PermissionRuleOut])
async def get_all_permissions(
        user: User = Depends(PermissionCheck("access_rule", "read")),
        db: AsyncSession = Depends(get_db)
):
    result = await db.execute(
        select(AccessRoleRule)
        .options(joinedload(AccessRoleRule.role), joinedload(AccessRoleRule.element))
    )
    rules = result.unique().scalars().all()
    return [PermissionRuleOut.model_validate({
        "id": rule.id,
        "role_name": rule.role.name,
        "element_name": rule.element.name,
        "read_permission": rule.read_permission,
        "read_all_permission": rule.read_all_permission,
        "create_permission": rule.create_permission,
        "update_permission": rule.update_permission,
        "update_all_permission": rule.update_all_permission,
        "delete_permission": rule.delete_permission,
        "delete_all_permission": rule.delete_all_permission,
    }) for rule in rules]


@app.post("/api/admin/permissions", status_code=201, response_model=PermissionRuleOut)
async def create_permission_rule(
        rule_data: PermissionRuleCreate,
        user: User = Depends(PermissionCheck("access_rule", "create")),
        db: AsyncSession = Depends(get_db)
):
    role = await db.execute(select(Role).where(Role.name == rule_data.role_name))
    role = role.scalar_one_or_none()
    if not role:
        raise HTTPException(404, f"Роль '{rule_data.role_name}' не найдена")

    element = await db.execute(select(BusinessElement).where(BusinessElement.name == rule_data.element_name))
    element = element.scalar_one_or_none()
    if not element:
        raise HTTPException(404, f"Элемент '{rule_data.element_name}' не найден")

    existing = await db.execute(
        select(AccessRoleRule).where(
            AccessRoleRule.role_id == role.id,
            AccessRoleRule.element_id == element.id
        )
    )
    if existing.scalar_one_or_none():
        raise HTTPException(400, "Правило для этой роли и элемента уже существует")

    rule = AccessRoleRule(
        role_id=role.id,
        element_id=element.id,
        read_permission=rule_data.read_permission,
        read_all_permission=rule_data.read_all_permission,
        create_permission=rule_data.create_permission,
        update_permission=rule_data.update_permission,
        update_all_permission=rule_data.update_all_permission,
        delete_permission=rule_data.delete_permission,
        delete_all_permission=rule_data.delete_all_permission
    )
    db.add(rule)
    await db.commit()
    await db.refresh(rule)

    return PermissionRuleOut.model_validate({
        "id": rule.id,
        "role_name": role.name,
        "element_name": element.name,
        "read_permission": rule.read_permission,
        "read_all_permission": rule.read_all_permission,
        "create_permission": rule.create_permission,
        "update_permission": rule.update_permission,
        "update_all_permission": rule.update_all_permission,
        "delete_permission": rule.delete_permission,
        "delete_all_permission": rule.delete_all_permission,
    })


@app.put("/api/admin/permissions/{rule_id}", response_model=PermissionRuleOut)
async def update_permission_rule(
        rule_id: int,
        rule_data: PermissionRuleUpdate,
        user: User = Depends(PermissionCheck("access_rule", "update")),
        db: AsyncSession = Depends(get_db)
):
    # Загружаем правило вместе с ролью и элементом
    result = await db.execute(
        select(AccessRoleRule)
        .options(joinedload(AccessRoleRule.role), joinedload(AccessRoleRule.element))
        .where(AccessRoleRule.id == rule_id)
    )
    rule = result.unique().scalar_one_or_none()

    if not rule:
        raise HTTPException(404, "Правило не найдено")

    # Обновляем только переданные поля
    for field in rule_data.model_dump(exclude_unset=True):
        setattr(rule, field, getattr(rule_data, field))

    await db.commit()

    # Возвращаем обновленное правило (данные уже загружены благодаря joinedload)
    return PermissionRuleOut.model_validate({
        "id": rule.id,
        "role_name": rule.role.name,
        "element_name": rule.element.name,
        "read_permission": rule.read_permission,
        "read_all_permission": rule.read_all_permission,
        "create_permission": rule.create_permission,
        "update_permission": rule.update_permission,
        "update_all_permission": rule.update_all_permission,
        "delete_permission": rule.delete_permission,
        "delete_all_permission": rule.delete_all_permission,
    })


@app.delete("/api/admin/permissions/{rule_id}")
async def delete_permission_rule(
        rule_id: int,
        user: User = Depends(PermissionCheck("access_rule", "delete")),
        db: AsyncSession = Depends(get_db)
):
    rule = await db.get(AccessRoleRule, rule_id)
    if not rule:
        raise HTTPException(404, "Правило не найдено")

    await db.delete(rule)
    await db.commit()
    return {"message": "Правило удалено"}


@app.delete("/api/admin/users/{email}/roles/{role_name}")
async def remove_role_from_user(
        email: str,
        role_name: str,
        admin: User = Depends(require_super_admin),
        db: AsyncSession = Depends(get_db)
):
    # Загружаем пользователя вместе с ролями (joinedload)
    result = await db.execute(
        select(User)
        .options(joinedload(User.roles))
        .where(User.email == email)
    )
    user = result.unique().scalar_one_or_none()
    if not user:
        raise HTTPException(404, "Пользователь не найден")

    # Загружаем роль
    role = await db.execute(select(Role).where(Role.name == role_name))
    role = role.scalar_one_or_none()
    if not role:
        raise HTTPException(404, "Роль не найдена")

    # Защита от самоудаления super_admin
    if user.id == admin.id and role_name == "super_admin":
        raise HTTPException(400, "Нельзя удалить роль супер-администратора у самого себя")

    # Теперь user.roles уже загружены, можно безопасно проверять
    if role in user.roles:
        user.roles.remove(role)
        await db.commit()

    return {"message": "Роль удалена", "user_roles": [r.name for r in user.roles]}


@app.delete("/api/admin/users/{email}/roles/{role_name}")
async def remove_role_from_user(
        email: str,
        role_name: str,
        admin: User = Depends(require_super_admin),
        db: AsyncSession = Depends(get_db)
):
    user = await db.execute(select(User).where(User.email == email))
    user = user.scalar_one_or_none()
    if not user:
        raise HTTPException(404, "Пользователь не найден")

    role = await db.execute(select(Role).where(Role.name == role_name))
    role = role.scalar_one_or_none()
    if not role:
        raise HTTPException(404, "Роль не найдена")

    if user.id == admin.id and role_name == "super_admin":
        raise HTTPException(400, "Нельзя удалить роль супер-администратора у самого себя")

    if role in user.roles:
        user.roles.remove(role)
        await db.commit()

    return {"message": "Роль удалена", "user_roles": [r.name for r in user.roles]}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app:app", host="0.0.0.0", port=8000, reload=True)
