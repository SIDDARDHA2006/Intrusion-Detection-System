import React from "react";
import { X } from "lucide-react";

export function ImageLightbox({ src, title, onClose }) {
  if (!src) return null;
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/65 backdrop-blur-sm p-4 sm:p-8"
      onClick={onClose}
    >
      <div
        className="soc-card max-w-5xl w-full p-4 sm:p-5 relative shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between mb-3 pb-2.5 border-b border-slate-200">
          <h3 className="text-sm font-semibold text-slate-900">{title}</h3>
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100"
            aria-label="Close image preview"
          >
            <X className="w-5 h-5" />
          </button>
        </div>
        <img
          src={src}
          alt={title}
          className="w-full max-h-[80vh] object-contain rounded-lg bg-white"
        />
      </div>
    </div>
  );
}
