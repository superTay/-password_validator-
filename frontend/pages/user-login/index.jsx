import React, { useState, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import WelcomeHeader from "./components/WelcomeHeader";
import LoginForm from "./components/LoginForm";
import LoginFooter from "./components/LoginFooter";

const UserLogin = () => {
  const navigate = useNavigate();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    // Limpia cualquier sesión anterior al cargar la página
    localStorage.removeItem("authToken");
    localStorage.removeItem("userInfo");
  }, []);

  const handleLogin = async (formData) => {
    setLoading(true);
    setError("");

    try {
      // --- INICIO DE LA MODIFICACIÓN ---
      // Llamada real a tu API de FastAPI
      const response = await fetch("http://127.0.0.1:8000/signin", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          username: formData.username,
          password: formData.password,
        }),
      });

      const data = await response.json();

      if (!response.ok) {
        // Si la respuesta no es exitosa (ej. 401 Unauthorized), lanza un error
        // FastAPI envía el detalle del error en 'data.detail'
        throw new Error(data.detail || "Invalid username or password.");
      }

      // Si el login es exitoso
      const authToken = `mock_token_${Date.now()}`; // Puedes generar un token real más adelante
      const userInfo = {
        username: data.username,
        loginTime: new Date().toISOString(),
      };

      // Almacenar datos de autenticación
      localStorage.setItem("authToken", authToken);
      localStorage.setItem("userInfo", JSON.stringify(userInfo));

      // Redirigir al dashboard
      navigate("/dashboard", { replace: true });
      // --- FIN DE LA MODIFICACIÓN ---
    } catch (err) {
      // Captura el error de la llamada fetch o el error lanzado manualmente
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-blue-50 via-white to-slate-50 flex items-center justify-center p-4">
      <div className="w-full max-w-md">
        <div className="bg-white rounded-2xl shadow-xl border border-slate-200 p-8">
          <WelcomeHeader />
          <LoginForm onSubmit={handleLogin} loading={loading} error={error} />
          <LoginFooter />
        </div>
      </div>
    </div>
  );
};

export default UserLogin;
