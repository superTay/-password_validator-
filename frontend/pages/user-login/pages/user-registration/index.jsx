import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import RegistrationHeader from "./components/RegistrationHeader";
import RegistrationForm from "./components/RegistrationForm";
import RegistrationFooter from "./components/RegistrationFooter";

const UserRegistration = () => {
  const navigate = useNavigate();
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState(false);

  const handleRegistration = async (formData) => {
    setLoading(true);
    setError("");

    try {
      // --- INICIO DE LA MODIFICACIÓN ---
      // Llamada real a tu API de FastAPI para el registro
      const response = await fetch("http://127.0.0.1:8000/signup", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          username: formData.username,
          password: formData.password,
          // Nota: tu API solo pide username y password, si pidiera email, lo añadirías aquí
          // email: formData.email
        }),
      });

      const data = await response.json();

      if (!response.ok) {
        // Si la respuesta no es exitosa (ej. 400 Bad Request)
        throw new Error(data.detail || "Registration failed.");
      }

      // Si el registro es exitoso
      setSuccess(true);

      // Redirigir a la página de login después de 3 segundos
      setTimeout(() => {
        navigate("/user-login", {
          replace: true,
          state: {
            message:
              "Account created successfully! Please sign in with your credentials.",
            newUser: formData.username,
          },
        });
      }, 3000);
      // --- FIN DE LA MODIFICACIÓN ---
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  if (success) {
    return (
      <div className="min-h-screen bg-gradient-to-br from-green-50 via-white to-slate-50 flex items-center justify-center p-4">
        <div className="bg-white rounded-2xl shadow-xl border border-slate-200 p-8 text-center">
          <div className="w-16 h-16 bg-green-100 rounded-full flex items-center justify-center mx-auto mb-4">
            <svg
              className="w-8 h-8 text-green-600"
              fill="none"
              viewBox="0 0 24 24"
              stroke="currentColor"
            >
              <path
                strokeLinecap="round"
                strokeLinejoin="round"
                strokeWidth={2}
                d="M5 13l4 4L19 7"
              />
            </svg>
          </div>
          <h2 className="text-2xl font-semibold text-slate-900 mb-2">
            Registration Successful!
          </h2>
          <p className="text-slate-600 mb-4">
            Your account has been created successfully. You will be redirected
            to the login page shortly.
          </p>
          <div className="animate-spin rounded-full h-6 w-6 border-b-2 border-slate-900 mx-auto"></div>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-gradient-to-br from-blue-50 via-white to-slate-50 flex items-center justify-center p-4">
      <div className="w-full max-w-md">
        <div className="bg-white rounded-2xl shadow-xl border border-slate-200 p-8">
          <RegistrationHeader />
          <RegistrationForm
            onSubmit={handleRegistration}
            loading={loading}
            error={error}
          />
          <RegistrationFooter />
        </div>
      </div>
    </div>
  );
};

export default UserRegistration;
