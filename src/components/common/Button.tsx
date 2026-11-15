import React from 'react';

interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'danger' | 'outline' | 'ghost';
  size?: 'xs' | 'sm' | 'md' | 'lg';
  icon?: React.ReactNode;
  isLoading?: boolean;
}

export const Button: React.FC<ButtonProps> = ({
  children,
  variant = 'secondary',
  size = 'md',
  icon,
  isLoading = false,
  className = '',
  disabled,
  ...props
}) => {
  const sizeClasses = {
    xs: 'px-2.5 py-1 text-xs rounded-lg',
    sm: 'px-3 py-1.5 text-xs rounded-lg',
    md: 'px-4 py-2 text-sm rounded-xl',
    lg: 'px-5 py-2.5 text-base rounded-xl',
  };

  const variantClasses = {
    primary:
      'bg-gradient-to-r from-purple-600 via-purple-700 to-indigo-600 hover:from-purple-500 hover:via-purple-600 hover:to-indigo-500 text-white font-semibold shadow-[0_4px_14px_rgba(124,58,237,0.3)] hover:shadow-[0_6px_20px_rgba(124,58,237,0.45)] focus:ring-2 focus:ring-purple-400 focus:outline-hidden dark:focus:ring-purple-500',
    secondary:
      'bg-slate-100 hover:bg-slate-200 text-slate-800 border border-slate-300 focus:ring-2 focus:ring-slate-400 dark:bg-slate-800/90 dark:hover:bg-slate-700 dark:text-slate-100 dark:border-slate-700 shadow-xs',
    danger:
      'bg-rose-600 hover:bg-rose-700 text-white font-semibold focus:ring-2 focus:ring-rose-500 shadow-xs dark:bg-rose-700 dark:hover:bg-rose-600',
    outline:
      'bg-transparent hover:bg-purple-50/80 text-slate-700 border border-slate-300 focus:ring-2 focus:ring-purple-400 dark:hover:bg-purple-950/40 dark:text-slate-300 dark:border-purple-900/50 dark:hover:border-purple-500/60 transition-colors',
    ghost:
      'bg-transparent hover:bg-slate-100 text-slate-700 focus:ring-2 focus:ring-slate-400 dark:hover:bg-slate-800/80 dark:text-slate-300 transition-colors',
  };

  return (
    <button
      className={`inline-flex items-center justify-center gap-2 font-medium transition-all duration-200 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed ${sizeClasses[size]} ${variantClasses[variant]} ${className}`}
      disabled={disabled || isLoading}
      {...props}
    >
      {isLoading ? (
        <span className="w-4 h-4 border-2 border-current border-t-transparent rounded-full animate-spin" />
      ) : (
        icon
      )}
      {children}
    </button>
  );
};
