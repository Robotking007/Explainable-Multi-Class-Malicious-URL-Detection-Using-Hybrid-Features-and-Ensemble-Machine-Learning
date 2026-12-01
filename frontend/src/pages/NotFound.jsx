import React from 'react';
import { useNavigate } from 'react-router-dom';
import { ShieldAlert, ArrowLeft } from 'lucide-react';

export const NotFound = () => {
  const navigate = useNavigate();

  return (
    <div className="flex flex-col items-center justify-center min-h-[60vh] text-center p-8">
      <div className="flex items-center justify-center text-[var(--workspace-muted)] mb-4">
        <ShieldAlert className="w-8 h-8" />
      </div>
      <h1 className="text-3xl font-semibold tracking-tight text-slate-100">Page not found</h1>
      <p className="text-sm text-slate-400 max-w-md mt-2">
        Check the address or choose a workspace from the navigation.
      </p>
      <button
        onClick={() => navigate('/workspace')}
        className="soc-btn-primary mt-6"
      >
        <ArrowLeft className="w-4 h-4" />
        <span>Return to Command Center</span>
      </button>
    </div>
  );
};

export default NotFound;
