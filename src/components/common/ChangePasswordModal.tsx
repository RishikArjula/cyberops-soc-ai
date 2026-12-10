import React, { useState, useRef, useMemo, useEffect } from 'react';
import {
  KeyRound,
  Lock,
  Eye,
  EyeOff,
  CheckCircle2,
  AlertTriangle,
  ShieldCheck,
  RefreshCw,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import {
  MIN_PASSWORD_LENGTH,
  validatePasswordStrength,
  validateChangePasswordInput,
} from '../../types/auth';
import { Modal } from './Modal';
import { Button } from './Button';

interface ChangePasswordModalProps {
  isOpen: boolean;
  onClose: () => void;
  onNavigateToProfile?: () => void;
}

export const ChangePasswordModal: React.FC<ChangePasswordModalProps> = ({
  isOpen,
  onClose,
  onNavigateToProfile,
}) => {
  const { changePassword } = useAuth();

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');
  const [showCurrentPassword, setShowCurrentPassword] = useState(false);
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [isChangingPassword, setIsChangingPassword] = useState(false);
  const [passwordFeedback, setPasswordFeedback] = useState<{
    type: 'success' | 'error';
    text: string;
  } | null>(null);
  const [completed, setCompleted] = useState(false);

  const submitInFlightRef = useRef(false);

  const passwordStrength = useMemo(
    () => validatePasswordStrength(newPassword, currentPassword),
    [newPassword, currentPassword]
  );

  const passwordsMatch =
    confirmNewPassword.length > 0 && newPassword === confirmNewPassword;
  const passwordsMismatch =
    confirmNewPassword.length > 0 && newPassword !== confirmNewPassword;

  // Reset all sensitive password fields whenever modal closes
  useEffect(() => {
    if (!isOpen) {
      setCurrentPassword('');
      setNewPassword('');
      setConfirmNewPassword('');
      setShowCurrentPassword(false);
      setShowNewPassword(false);
      setShowConfirmPassword(false);
      setPasswordFeedback(null);
      setCompleted(false);
      submitInFlightRef.current = false;
      setIsChangingPassword(false);
    }
  }, [isOpen]);

  const handleSafeClose = () => {
    if (isChangingPassword || submitInFlightRef.current) return;
    onClose();
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isChangingPassword || submitInFlightRef.current) {
      return;
    }

    setPasswordFeedback(null);

    const validation = validateChangePasswordInput({
      currentPassword,
      newPassword,
      confirmNewPassword,
    });

    if (!validation.valid) {
      setPasswordFeedback({
        type: 'error',
        text: validation.error || 'Please resolve the highlighted password requirements.',
      });
      return;
    }

    submitInFlightRef.current = true;
    setIsChangingPassword(true);

    try {
      const res = await changePassword(currentPassword, newPassword, confirmNewPassword);
      if (res.success) {
        setCurrentPassword('');
        setNewPassword('');
        setConfirmNewPassword('');
        setShowCurrentPassword(false);
        setShowNewPassword(false);
        setShowConfirmPassword(false);
        setCompleted(true);
        setPasswordFeedback({
          type: 'success',
          text: 'Your password has been updated securely. Your active operator session remains preserved.',
        });
      } else {
        setPasswordFeedback({
          type: 'error',
          text:
            res.error ||
            'Unable to update password. Please verify your current password and try again.',
        });
      }
    } catch {
      setPasswordFeedback({
        type: 'error',
        text: 'An unexpected error occurred while updating your password. Please try again.',
      });
    } finally {
      submitInFlightRef.current = false;
      setIsChangingPassword(false);
    }
  };

  return (
    <Modal
      isOpen={isOpen}
      onClose={handleSafeClose}
      title="Change Account Password"
      subtitle="Verify your current password to set a new access credential."
      maxWidth="md"
    >
      {completed && passwordFeedback?.type === 'success' ? (
        <div className="space-y-4">
          <div
            role="status"
            className="p-4 rounded-xl bg-emerald-50 dark:bg-emerald-950/60 border border-emerald-200 dark:border-emerald-800 space-y-2"
          >
            <div className="flex items-center gap-2 text-emerald-800 dark:text-emerald-300 font-semibold text-sm">
              <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
              <span>Password Updated Successfully</span>
            </div>
            <p className="text-xs text-emerald-700 dark:text-emerald-300/90 leading-relaxed">
              {passwordFeedback.text}
            </p>
          </div>

          <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-end gap-2 pt-2">
            {onNavigateToProfile && (
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => {
                  onClose();
                  onNavigateToProfile();
                }}
                className="text-xs cursor-pointer"
              >
                Manage Active Sessions
              </Button>
            )}
            <Button
              type="button"
              variant="primary"
              size="sm"
              onClick={onClose}
              className="text-xs bg-purple-600 hover:bg-purple-700 text-white cursor-pointer"
            >
              Return to Workspace
            </Button>
          </div>
        </div>
      ) : (
        <form onSubmit={handleSubmit} className="space-y-4">
          {passwordFeedback && (
            <div
              role={passwordFeedback.type === 'error' ? 'alert' : 'status'}
              className={`p-3 rounded-lg text-xs flex items-center gap-2 border ${
                passwordFeedback.type === 'success'
                  ? 'bg-emerald-50 text-emerald-800 border-emerald-200 dark:bg-emerald-950/70 dark:text-emerald-300 dark:border-emerald-800'
                  : 'bg-rose-50 text-rose-800 border-rose-200 dark:bg-rose-950/70 dark:text-rose-300 dark:border-rose-800'
              }`}
            >
              {passwordFeedback.type === 'success' ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
              ) : (
                <AlertTriangle className="w-4 h-4 text-rose-600 dark:text-rose-400 shrink-0" />
              )}
              <span>{passwordFeedback.text}</span>
            </div>
          )}

          {/* Current Password */}
          <div className="space-y-1">
            <label
              htmlFor="modal-current-password"
              className="block text-xs font-semibold text-slate-700 dark:text-slate-300"
            >
              Current Password <span className="text-rose-500">*</span>
            </label>
            <div className="relative">
              <input
                id="modal-current-password"
                type={showCurrentPassword ? 'text' : 'password'}
                value={currentPassword}
                onChange={(e) => {
                  setCurrentPassword(e.target.value);
                  if (passwordFeedback) setPasswordFeedback(null);
                }}
                autoComplete="current-password"
                required
                disabled={isChangingPassword}
                placeholder="Enter your current password"
                className="w-full px-3 py-2 pl-9 pr-9 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-hidden focus:ring-2 focus:ring-purple-500 dark:focus:ring-cyan-400 transition disabled:opacity-60"
              />
              <Lock className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <button
                type="button"
                onClick={() => setShowCurrentPassword((prev) => !prev)}
                disabled={isChangingPassword}
                aria-label={
                  showCurrentPassword ? 'Hide current password' : 'Show current password'
                }
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer disabled:opacity-50"
              >
                {showCurrentPassword ? (
                  <EyeOff className="w-3.5 h-3.5" />
                ) : (
                  <Eye className="w-3.5 h-3.5" />
                )}
              </button>
            </div>
          </div>

          {/* New Password */}
          <div className="space-y-1">
            <label
              htmlFor="modal-new-password"
              className="block text-xs font-semibold text-slate-700 dark:text-slate-300"
            >
              New Password <span className="text-rose-500">*</span>
            </label>
            <div className="relative">
              <input
                id="modal-new-password"
                type={showNewPassword ? 'text' : 'password'}
                value={newPassword}
                onChange={(e) => {
                  setNewPassword(e.target.value);
                  if (passwordFeedback) setPasswordFeedback(null);
                }}
                autoComplete="new-password"
                required
                disabled={isChangingPassword}
                placeholder={`Minimum ${MIN_PASSWORD_LENGTH} characters`}
                aria-describedby="modal-password-strength modal-password-requirements"
                className="w-full px-3 py-2 pl-9 pr-9 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-hidden focus:ring-2 focus:ring-purple-500 dark:focus:ring-cyan-400 transition disabled:opacity-60"
              />
              <KeyRound className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <button
                type="button"
                onClick={() => setShowNewPassword((prev) => !prev)}
                disabled={isChangingPassword}
                aria-label={showNewPassword ? 'Hide new password' : 'Show new password'}
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer disabled:opacity-50"
              >
                {showNewPassword ? (
                  <EyeOff className="w-3.5 h-3.5" />
                ) : (
                  <Eye className="w-3.5 h-3.5" />
                )}
              </button>
            </div>

            {/* Password Strength Meter */}
            <div id="modal-password-strength" className="pt-1 space-y-1">
              <div className="flex items-center justify-between text-[11px]">
                <span className="text-slate-500 dark:text-slate-400">Password Strength</span>
                <span
                  className={`font-mono font-semibold uppercase ${
                    newPassword.length === 0
                      ? 'text-slate-400 dark:text-slate-500'
                      : passwordStrength.strength === 'strong'
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : passwordStrength.strength === 'good'
                      ? 'text-cyan-600 dark:text-cyan-400'
                      : passwordStrength.strength === 'fair'
                      ? 'text-amber-600 dark:text-amber-400'
                      : 'text-rose-600 dark:text-rose-400'
                  }`}
                >
                  {newPassword.length === 0 ? 'Not Set' : passwordStrength.strength}
                </span>
              </div>
              <div className="grid grid-cols-5 gap-1 h-1.5" aria-hidden="true">
                {[1, 2, 3, 4, 5].map((segment) => {
                  const active = passwordStrength.score >= segment;
                  const barColor =
                    passwordStrength.strength === 'strong'
                      ? 'bg-emerald-500'
                      : passwordStrength.strength === 'good'
                      ? 'bg-cyan-500'
                      : passwordStrength.strength === 'fair'
                      ? 'bg-amber-500'
                      : 'bg-rose-500';
                  return (
                    <div
                      key={segment}
                      className={`rounded-full transition-colors ${
                        active ? barColor : 'bg-slate-200 dark:bg-slate-800'
                      }`}
                    />
                  );
                })}
              </div>
            </div>
          </div>

          {/* Confirm New Password */}
          <div className="space-y-1">
            <label
              htmlFor="modal-confirm-password"
              className="block text-xs font-semibold text-slate-700 dark:text-slate-300"
            >
              Confirm New Password <span className="text-rose-500">*</span>
            </label>
            <div className="relative">
              <input
                id="modal-confirm-password"
                type={showConfirmPassword ? 'text' : 'password'}
                value={confirmNewPassword}
                onChange={(e) => {
                  setConfirmNewPassword(e.target.value);
                  if (passwordFeedback) setPasswordFeedback(null);
                }}
                autoComplete="new-password"
                required
                disabled={isChangingPassword}
                placeholder="Re-enter new password"
                aria-invalid={passwordsMismatch}
                className={`w-full px-3 py-2 pl-9 pr-9 text-xs rounded-lg border bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-hidden focus:ring-2 transition disabled:opacity-60 ${
                  passwordsMismatch
                    ? 'border-rose-400 focus:ring-rose-400'
                    : passwordsMatch
                    ? 'border-emerald-400 dark:border-emerald-600 focus:ring-emerald-500'
                    : 'border-slate-300 dark:border-slate-700 focus:ring-purple-500 dark:focus:ring-cyan-400'
                }`}
              />
              <Lock className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <button
                type="button"
                onClick={() => setShowConfirmPassword((prev) => !prev)}
                disabled={isChangingPassword}
                aria-label={
                  showConfirmPassword
                    ? 'Hide confirm new password'
                    : 'Show confirm new password'
                }
                className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer disabled:opacity-50"
              >
                {showConfirmPassword ? (
                  <EyeOff className="w-3.5 h-3.5" />
                ) : (
                  <Eye className="w-3.5 h-3.5" />
                )}
              </button>
            </div>

            {confirmNewPassword.length > 0 && (
              <p
                className={`text-[11px] flex items-center gap-1 pt-0.5 ${
                  passwordsMatch
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : 'text-rose-600 dark:text-rose-400'
                }`}
              >
                {passwordsMatch ? (
                  <>
                    <CheckCircle2 className="w-3 h-3 shrink-0" />
                    <span>Passwords match</span>
                  </>
                ) : (
                  <>
                    <AlertTriangle className="w-3 h-3 shrink-0" />
                    <span>Passwords do not match</span>
                  </>
                )}
              </p>
            )}
          </div>

          {/* Password Requirements Checklist */}
          <div
            id="modal-password-requirements"
            className="p-3 bg-slate-50 dark:bg-slate-950/70 rounded-lg border border-slate-200 dark:border-slate-800 space-y-1.5"
          >
            <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
              Password Security Requirements
            </div>
            <ul className="grid grid-cols-1 sm:grid-cols-2 gap-1 text-[10px]">
              {passwordStrength.requirements.map((req) => (
                <li
                  key={req.id}
                  className={`flex items-center gap-1.5 ${
                    req.met
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : 'text-slate-500 dark:text-slate-400'
                  }`}
                >
                  <CheckCircle2
                    className={`w-3 h-3 shrink-0 ${
                      req.met
                        ? 'text-emerald-600 dark:text-emerald-400'
                        : 'text-slate-300 dark:text-slate-600'
                    }`}
                  />
                  <span>{req.label}</span>
                </li>
              ))}
            </ul>
          </div>

          {/* Footer Actions */}
          <div className="flex items-center justify-between gap-2 pt-2 border-t border-slate-200 dark:border-slate-800">
            <span className="text-[10px] text-slate-500 dark:text-slate-400">
              Reauthentication is verified before updating.
            </span>
            <div className="flex items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleSafeClose}
                disabled={isChangingPassword}
                className="text-xs cursor-pointer"
              >
                Cancel
              </Button>
              <Button
                type="submit"
                variant="primary"
                size="sm"
                disabled={isChangingPassword}
                icon={
                  isChangingPassword ? (
                    <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <KeyRound className="w-3.5 h-3.5" />
                  )
                }
                className="text-xs bg-purple-600 hover:bg-purple-700 dark:bg-purple-600 dark:hover:bg-purple-500 text-white cursor-pointer"
              >
                {isChangingPassword ? 'Updating...' : 'Update Password'}
              </Button>
            </div>
          </div>
        </form>
      )}
    </Modal>
  );
};
