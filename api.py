# api.py
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from auth_system.user_manager import UserManager
from auth_system.exceptions import AuthError
from fastapi.middleware.cors import CORSMiddleware

# Inicializa la aplicación FastAPI y tu gestor de usuarios
app = FastAPI()

# Orígenes permitidos (la dirección de tu frontend React)
# Vite suele usar el puerto 5173 por defecto
origins = [
    "http://localhost:5173",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["*"], # Permite todos los métodos (GET, POST, etc.)
    allow_headers=["*"], # Permite todas las cabeceras
)


user_manager = UserManager()

# Define los modelos de datos que la API espera recibir
# Pydantic se encarga de validar que los datos son correctos
class UserCredentials(BaseModel):
    username: str
    password: str

@app.post("/signup")
def signup_endpoint(credentials: UserCredentials):
    """Endpoint to handle user registration."""
    try:
        user_manager.sign_up(credentials.username, credentials.password)
        return {"message": "User registered successfully"}
    except AuthError as e:
        # Lanza un error HTTP que el frontend pueda entender
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/signin")
def signin_endpoint(credentials: UserCredentials):
    """Endpoint to handle user sign-in."""
    try:
        user = user_manager.sign_in(credentials.username, credentials.password)
        return {"message": f"Welcome back, {user.username}!", "username": user.username}
    except AuthError as e:
        raise HTTPException(status_code=401, detail=str(e)) # 401 Unauthorized es más apropiado aquí



# Para ejecutar la API, abre una terminal y escribe:
# uvicorn api:app --reload
