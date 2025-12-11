from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import mysql.connector
from passlib.hash import bcrypt
from jose import jwt
from datetime import datetime, timedelta

# -----------------------------
# CONFIGURAÇÕES
# -----------------------------
SECRET_KEY = "25-09-08"
ALGORITHM = "HS256"

# -----------------------------
# FastAPI e CORS
# -----------------------------
app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],  # só domínio + porta
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# -----------------------------
# Conexão com MySQL
# -----------------------------
def connect_db():
    return mysql.connector.connect(
        host="localhost",
        user="root",
        password="",
        database="borgez"
    )

# -----------------------------
# Models Pydantic
# -----------------------------
class RegisterData(BaseModel):
    nome: str
    telefone: str
    data_nascimento: str  
    email: str
    senha: str

class LoginData(BaseModel):
    email: str
    senha: str

# -----------------------------
# Registro de Usuário
# -----------------------------
@app.post("/register")
def register(data: RegisterData):
    senha_hash = bcrypt.hash(data.senha)
    tipo = "usuario"  # tipo padrão

    db = connect_db()
    cursor = db.cursor()

    try:
        cursor.execute(
            """
            INSERT INTO usuarios (nome, telefone, data_nascimento, tipo, email, senha)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (data.nome, data.telefone, data.data_nascimento, tipo, data.email, senha_hash)
        )
        db.commit()
    except mysql.connector.IntegrityError:
        raise HTTPException(status_code=400, detail="Email já cadastrado")
    finally:
        cursor.close()
        db.close()

    return {"message": "Usuário registrado com sucesso!"}

# -----------------------------
# Login de Usuário
# -----------------------------
@app.post("/login")
def login(data: LoginData):
    db = connect_db()
    cursor = db.cursor(dictionary=True)

    cursor.execute("SELECT * FROM usuarios WHERE email = %s", (data.email,))
    user = cursor.fetchone()

    cursor.close()
    db.close()

    if not user or not bcrypt.verify(data.senha, user["senha"]):
        raise HTTPException(status_code=401, detail="Email ou senha incorretos")

    # Gerar token JWT
    token = jwt.encode(
        {
            "sub": user["email"],
            "exp": datetime.utcnow() + timedelta(hours=3)
        },
        SECRET_KEY,
        algorithm=ALGORITHM
    )

    return {
        "token": token,
        "nome": user["nome"],
        "tipo": user["tipo"],
        "email": user["email"]
    }

# -----------------------------
# Teste de rota protegida
# -----------------------------
@app.get("/teste")
def teste():
    return {"message": "API funcionando!"}
