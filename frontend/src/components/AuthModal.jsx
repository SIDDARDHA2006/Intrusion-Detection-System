import React, { useState } from "react";
import { Shield, X } from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { extractApiError } from "../api/client";

export function AuthModal({ onClose }) {
  const { login, register } = useAuth();
  const [mode, setMode] = useState("login");
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      if (mode === "login") {
        await login(username, password);
      } else {
        await register({ username, email, full_name: fullName, password });
      }
      onClose();
    } catch (err) {
      setError(extractApiError(err, "Authentication failed"));
    } finally {
      setSubmitting(false);
    }
  };

  const quickLogin = async (u, p) => {
    setError("");
    setSubmitting(true);
    try {
      await login(u, p);
      onClose();
    } catch (err) {
      setError(extractApiError(err, "Sign in failed"));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-xs p-4">
      <div className="soc-card w-full max-w-md p-6 relative">
        <button
          onClick={onClose}
          className="absolute top-4 right-4 text-slate-400 hover:text-white"
          aria-label="Close sign in"
        >
          <X className="w-5 h-5" />
        </button>

        <div className="flex items-center gap-2.5 mb-5">
          <div className="p-2 rounded-lg bg-cyan-500/15 border border-cyan-500/30">
            <Shield className="w-5 h-5 text-cyan-400" />
          </div>
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              {mode === "login" ? "SOC Analyst Authentication" : "Register Analyst Account"}
            </h2>
            <p className="text-xs text-slate-400">JWT-secured access for exports & admin policy</p>
          </div>
        </div>

        {error && (
          <div className="mb-4 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-3.5">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Username</label>
            <input
              type="text"
              required
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="soc-input w-full"
              placeholder="soc_analyst"
            />
          </div>
          {mode === "register" && (
            <>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Full Name</label>
                <input
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  className="soc-input w-full"
                  placeholder="Alex Rivera"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Email</label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="soc-input w-full"
                  placeholder="analyst@company.com"
                />
              </div>
            </>
          )}
          <div>
            <label className="block text-xs text-slate-400 mb-1">Password</label>
            <input
              type="password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="soc-input w-full"
              placeholder="••••••••••••"
            />
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm transition disabled:opacity-50"
          >
            {submitting ? "Authenticating..." : mode === "login" ? "Sign In" : "Create Account"}
          </button>
        </form>

        {mode === "login" && (
          <div className="mt-4 pt-4 border-t border-slate-800 space-y-2">
            <p className="text-[11px] uppercase tracking-wider text-slate-500">Demo Environment Accounts</p>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                disabled={submitting}
                onClick={() => quickLogin("soc_admin", "NetSentinelAdmin!2026")}
                className="px-3 py-2 rounded-lg text-xs bg-violet-500/15 hover:bg-violet-500/25 text-violet-300 border border-violet-500/30 transition"
              >
                SOC Admin
              </button>
              <button
                type="button"
                disabled={submitting}
                onClick={() => quickLogin("soc_analyst", "NetSentinelAnalyst!2026")}
                className="px-3 py-2 rounded-lg text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition"
              >
                SOC Analyst
              </button>
            </div>
          </div>
        )}

        <div className="mt-4 text-center text-xs text-slate-400">
          {mode === "login" ? (
            <button onClick={() => setMode("register")} className="text-cyan-400 hover:underline">
              Need an analyst account? Register
            </button>
          ) : (
            <button onClick={() => setMode("login")} className="text-cyan-400 hover:underline">
              Already have an account? Sign In
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
