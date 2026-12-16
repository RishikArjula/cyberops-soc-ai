import React, { useState, useRef, useEffect, useMemo, useCallback, useReducer } from 'react';
import {
  UserProfile,
  ROLE_METADATA,
  ROLE_PERMISSIONS,
  UpdateProfileInput,
  MIN_PASSWORD_LENGTH,
  validateProfileInput,
  validatePasswordStrength,
  validateChangePasswordInput,
  getEffectiveTitle,
  formatDisplayPlatformUserId,
  isValidPlatformUserId,
} from '../../types/auth';
import { useAuth } from '../../context/AuthContext';
import { useTheme } from '../../context/ThemeContext';
import { validateAvatarFile } from '../../services/avatarStorageService';
import {
  fetchAccountActivityPage,
  DEFAULT_ACCOUNT_ACTIVITY_PAGE_SIZE,
} from '../../repositories/AccountActivityRepository';
import {
  AccountActivityCategory,
  AccountActivityEntry,
  ACCOUNT_ACTIVITY_CATEGORY_LABELS,
} from '../../types/accountActivity';
import { IST_TIMEZONE, formatDateTimeIST, getDualClockTime } from '../../utils/timeUtils';
import { ProvenanceBadge } from './ProvenanceBadge';
import { Button } from './Button';
import { Modal } from './Modal';
import { AvatarCropModal } from './AvatarCropModal';
import {
  User,
  Shield,
  CheckCircle2,
  LogOut,
  Mail,
  Pencil,
  X,
  Save,
  AlertTriangle,
  Lock,
  RefreshCw,
  Camera,
  Trash2,
  Upload,
  KeyRound,
  Eye,
  EyeOff,
  Monitor,
  Sun,
  Moon,
  Clock,
  Globe,
  HardDrive,
  History,
  ChevronLeft,
  ChevronRight,
} from 'lucide-react';

interface UserProfilePageProps {
  currentUser: UserProfile;
  onLogout: () => Promise<void>;
  onReturnToDashboard?: () => void;
}

export interface AccountActivityPaginationState {
  page: number;
  category: AccountActivityCategory | 'all';
  refreshNonce: number;
}

export type AccountActivityPaginationAction =
  | { type: 'next'; hasMore: boolean }
  | { type: 'previous' }
  | { type: 'category'; category: AccountActivityCategory | 'all' }
  | { type: 'refresh' }
  | { type: 'mutation_refresh' }
  | { type: 'retry' }
  | { type: 'user_changed' };

export function reduceAccountActivityPagination(
  state: AccountActivityPaginationState,
  action: AccountActivityPaginationAction
): AccountActivityPaginationState {
  switch (action.type) {
    case 'next':
      return action.hasMore ? { ...state, page: state.page + 1 } : state;
    case 'previous':
      return { ...state, page: Math.max(1, state.page - 1) };
    case 'category':
      return {
        page: 1,
        category: action.category,
        refreshNonce: state.refreshNonce,
      };
    case 'refresh':
    case 'mutation_refresh':
      return {
        ...state,
        page: 1,
        refreshNonce: state.refreshNonce + 1,
      };
    case 'retry':
      return {
        ...state,
        refreshNonce: state.refreshNonce + 1,
      };
    case 'user_changed':
      return {
        ...state,
        page: 1,
      };
  }
}

export const UserProfilePage: React.FC<UserProfilePageProps> = ({
  currentUser,
  onLogout,
  onReturnToDashboard,
}) => {
  const {
    updateProfile,
    uploadAvatar,
    removeAvatar,
    changePassword,
    sessionMetadata,
    signOutOtherSessions,
    signOutAllSessions,
    rememberMe,
    setRememberMe,
  } = useAuth();
  const { theme, setTheme } = useTheme();
  const roleMeta = ROLE_METADATA[currentUser.role];
  const permissions = ROLE_PERMISSIONS[currentUser.role] || [];

  const [isEditing, setIsEditing] = useState(false);
  const [formData, setFormData] = useState<UpdateProfileInput>({
    name: currentUser.name || '',
    callsign: currentUser.callsign || '',
    title: getEffectiveTitle(currentUser),
  });

  const [fieldErrors, setFieldErrors] = useState<{
    name?: string;
    callsign?: string;
    title?: string;
  }>({});

  const [isSaving, setIsSaving] = useState(false);
  const [statusMessage, setStatusMessage] = useState<{
    type: 'success' | 'error';
    text: string;
  } | null>(null);

  // Avatar Management State
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [avatarModalOpen, setAvatarModalOpen] = useState(false);
  const [previewFile, setPreviewFile] = useState<File | null>(null);
  const [previewUrl, setPreviewUrl] = useState<string | null>(null);
  const [isUploadingAvatar, setIsUploadingAvatar] = useState(false);
  const [isRemovingAvatar, setIsRemovingAvatar] = useState(false);
  const [avatarError, setAvatarError] = useState<string | null>(null);
  const [imageLoadFailed, setImageLoadFailed] = useState(false);

  // Account Security / Change Password State (independent of profile info form)
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');
  const [showCurrentPassword, setShowCurrentPassword] = useState(false);
  const [showNewPassword, setShowNewPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [isChangingPassword, setIsChangingPassword] = useState(false);
  const passwordSubmitInFlightRef = useRef(false);
  const [passwordFeedback, setPasswordFeedback] = useState<{
    type: 'success' | 'error';
    text: string;
  } | null>(null);

  const passwordStrength = useMemo(
    () => validatePasswordStrength(newPassword, currentPassword),
    [newPassword, currentPassword]
  );

  const passwordsMatch =
    confirmNewPassword.length > 0 && newPassword === confirmNewPassword;
  const passwordsMismatch =
    confirmNewPassword.length > 0 && newPassword !== confirmNewPassword;

  // Sessions & Preferences State (independent of profile editing & password forms)
  const [confirmSessionAction, setConfirmSessionAction] = useState<'others' | 'global' | null>(null);
  const [isProcessingSessionAction, setIsProcessingSessionAction] = useState(false);
  const sessionActionInFlightRef = useRef(false);
  const [sessionPrefFeedback, setSessionPrefFeedback] = useState<{
    type: 'success' | 'error';
    text: string;
  } | null>(null);
  const [clockSnapshot, setClockSnapshot] = useState(() => getDualClockTime());

  // Account Activity History State
  const [activityItems, setActivityItems] = useState<AccountActivityEntry[]>([]);
  const [activityTotalCount, setActivityTotalCount] = useState(0);
  const [activityHasMore, setActivityHasMore] = useState(false);
  const [activityPagination, dispatchActivityPagination] = useReducer(
    reduceAccountActivityPagination,
    {
      page: 1,
      category: 'all',
      refreshNonce: 0,
    }
  );
  const {
    page: activityPage,
    category: activityCategory,
    refreshNonce: activityRefreshNonce,
  } = activityPagination;
  const [activitySourceMode, setActivitySourceMode] = useState<'live_supabase' | 'offline_demo'>(
    'offline_demo'
  );
  const [isLoadingActivity, setIsLoadingActivity] = useState(true);
  const [activityError, setActivityError] = useState<string | null>(null);
  const activityRequestGenRef = useRef(0);

  const loadAccountActivity = useCallback(
    async (targetPage: number, targetCategory: AccountActivityCategory | 'all') => {
      const requestGen = ++activityRequestGenRef.current;
      setIsLoadingActivity(true);
      setActivityError(null);

      try {
        const result = await fetchAccountActivityPage({
          user: currentUser,
          page: targetPage,
          pageSize: DEFAULT_ACCOUNT_ACTIVITY_PAGE_SIZE,
          category: targetCategory,
        });

        if (activityRequestGenRef.current !== requestGen) return;

        setActivityItems(result.items);
        setActivityTotalCount(result.totalCount);
        setActivityHasMore(result.hasMore);
        setActivitySourceMode(result.sourceMode);
      } catch (err: unknown) {
        if (activityRequestGenRef.current !== requestGen) return;
        setActivityItems([]);
        setActivityTotalCount(0);
        setActivityHasMore(false);
        setActivityError(
          err instanceof Error
            ? err.message
            : 'Unable to load account activity history right now. Please try again.'
        );
      } finally {
        if (activityRequestGenRef.current === requestGen) {
          setIsLoadingActivity(false);
        }
      }
    },
    [currentUser]
  );

  useEffect(() => {
    dispatchActivityPagination({ type: 'user_changed' });
  }, [currentUser.id]);

  useEffect(() => {
    loadAccountActivity(activityPage, activityCategory);
  }, [loadAccountActivity, activityPage, activityCategory, activityRefreshNonce]);

  useEffect(() => {
    const timer = setInterval(() => {
      setClockSnapshot(getDualClockTime());
    }, 30000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    setImageLoadFailed(false);
  }, [currentUser.avatarUrl]);

  useEffect(() => {
    return () => {
      if (previewUrl) {
        URL.revokeObjectURL(previewUrl);
      }
    };
  }, [previewUrl]);

  const displayTitle = getEffectiveTitle(currentUser);

  const handleFileSelected = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;

    setAvatarError(null);
    setStatusMessage(null);

    // Validate file format, size (max 2 MB), and binary magic bytes
    const validation = await validateAvatarFile(file);
    if (!validation.valid) {
      setStatusMessage({
        type: 'error',
        text: validation.error || 'Invalid image file selected.',
      });
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
      return;
    }

    // Create memory object URL for preview
    if (previewUrl) {
      URL.revokeObjectURL(previewUrl);
    }
    const url = URL.createObjectURL(file);
    setPreviewFile(file);
    setPreviewUrl(url);
    setAvatarModalOpen(true);
  };

  const handleCloseAvatarModal = () => {
    if (previewUrl) {
      URL.revokeObjectURL(previewUrl);
    }
    setPreviewFile(null);
    setPreviewUrl(null);
    setAvatarError(null);
    setAvatarModalOpen(false);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const handleConfirmUpload = async (croppedFile: File) => {
    if (!croppedFile || isUploadingAvatar) return;

    setIsUploadingAvatar(true);
    setAvatarError(null);

    try {
      const res = await uploadAvatar(croppedFile);
      if (res.success) {
        handleCloseAvatarModal();
        setStatusMessage({
          type: 'success',
          text: res.isDemo
            ? 'Operator photo preview loaded in demo mode (Storage unconfigured).'
            : 'Operator profile photo updated and saved to private storage.',
        });
        if (!res.isDemo) {
          dispatchActivityPagination({ type: 'mutation_refresh' });
        }
      } else {
        setAvatarError(res.error || 'Failed to upload photo to storage.');
      }
    } catch (err: any) {
      setAvatarError(err?.message || 'An unexpected error occurred during photo upload.');
    } finally {
      setIsUploadingAvatar(false);
    }
  };

  const handleRemoveAvatar = async () => {
    if (!currentUser.avatarUrl && !currentUser.avatarPath) return;

    setIsRemovingAvatar(true);
    setStatusMessage(null);

    try {
      const res = await removeAvatar();
      if (res.success) {
        setStatusMessage({
          type: 'success',
          text:
            'Profile photo removed. Operational callsign initials restored.' +
            (res.warning ? ` (${res.warning})` : ''),
        });
        dispatchActivityPagination({ type: 'mutation_refresh' });
      } else {
        setStatusMessage({
          type: 'error',
          text: res.error || 'Failed to remove profile photo.',
        });
      }
    } catch (err: any) {
      setStatusMessage({
        type: 'error',
        text: err?.message || 'An unexpected error occurred while removing photo.',
      });
    } finally {
      setIsRemovingAvatar(false);
    }
  };

  const handleStartEdit = () => {
    setFormData({
      name: currentUser.name || '',
      callsign: currentUser.callsign || '',
      title: getEffectiveTitle(currentUser),
    });
    setFieldErrors({});
    setStatusMessage(null);
    setIsEditing(true);
  };

  const handleCancelEdit = () => {
    // Restore original values from currentUser
    setFormData({
      name: currentUser.name || '',
      callsign: currentUser.callsign || '',
      title: getEffectiveTitle(currentUser),
    });
    setFieldErrors({});
    setStatusMessage(null);
    setIsEditing(false);
  };

  const handleFieldChange = (field: keyof UpdateProfileInput, value: string) => {
    setFormData((prev) => ({
      ...prev,
      [field]: field === 'callsign' ? value.toUpperCase() : value,
    }));
    // Clear error for that field as user types
    if (fieldErrors[field]) {
      setFieldErrors((prev) => ({ ...prev, [field]: undefined }));
    }
    if (statusMessage) {
      setStatusMessage(null);
    }
  };

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatusMessage(null);

    // Client-side validation
    const validation = validateProfileInput(formData);
    if (!validation.valid || !validation.sanitized) {
      const err = validation.error || 'Please correct the highlighted errors.';
      const errors: typeof fieldErrors = {};
      if (err.includes('Full name')) errors.name = err;
      else if (err.includes('Callsign')) errors.callsign = err;
      else if (err.includes('Professional title')) errors.title = err;
      setFieldErrors(errors);
      setStatusMessage({ type: 'error', text: err });
      return;
    }

    setFieldErrors({});
    setIsSaving(true);

    try {
      const res = await updateProfile(validation.sanitized);
      if (res.success) {
        setStatusMessage({
          type: 'success',
          text: 'Operator profile details updated successfully.',
        });
        setIsEditing(false);
        dispatchActivityPagination({ type: 'mutation_refresh' });
      } else {
        setStatusMessage({
          type: 'error',
          text: res.error || 'Failed to update profile. Please verify input values.',
        });
      }
    } catch (err: any) {
      setStatusMessage({
        type: 'error',
        text: err?.message || 'An unexpected error occurred while saving profile.',
      });
    } finally {
      setIsSaving(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isChangingPassword || passwordSubmitInFlightRef.current) {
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

    passwordSubmitInFlightRef.current = true;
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
        setPasswordFeedback({
          type: 'success',
          text: 'Your password has been updated. Your active session and storage preferences remain preserved.',
        });
        dispatchActivityPagination({ type: 'mutation_refresh' });
      } else {
        setPasswordFeedback({
          type: 'error',
          text: res.error || 'Unable to update password. Please verify your entries and try again.',
        });
        dispatchActivityPagination({ type: 'mutation_refresh' });
      }
    } catch {
      setPasswordFeedback({
        type: 'error',
        text: 'An unexpected error occurred while updating your password. Please try again.',
      });
    } finally {
      passwordSubmitInFlightRef.current = false;
      setIsChangingPassword(false);
    }
  };

  const handlePersistencePreferenceChange = (nextRememberMe: boolean) => {
    if (nextRememberMe === rememberMe) return;
    setRememberMe(nextRememberMe);
    setSessionPrefFeedback({
      type: 'success',
      text: nextRememberMe
        ? 'Session persistence updated to This Browser (Local Storage). Your active session was preserved.'
        : 'Session persistence updated to This Session Only (Session Storage). Persistent browser tokens were cleared.',
    });
  };

  const handleThemePreferenceChange = (nextTheme: 'light' | 'dark') => {
    if (nextTheme === theme) return;
    setTheme(nextTheme);
    setSessionPrefFeedback({
      type: 'success',
      text: `Visual theme switched to ${nextTheme === 'dark' ? 'Dark' : 'Light'} mode across workspace controls.`,
    });
  };

  const handleExecuteConfirmedSessionAction = async () => {
    if (!confirmSessionAction || isProcessingSessionAction || sessionActionInFlightRef.current) {
      return;
    }

    const actionToRun = confirmSessionAction;
    sessionActionInFlightRef.current = true;
    setIsProcessingSessionAction(true);
    setSessionPrefFeedback(null);

    try {
      if (actionToRun === 'others') {
        const res = await signOutOtherSessions();
        setConfirmSessionAction(null);
        if (res.success) {
          setSessionPrefFeedback({
            type: 'success',
            text: 'All other active sessions and devices have been signed out. Your current browser session remains active.',
          });
          dispatchActivityPagination({ type: 'mutation_refresh' });
        } else {
          setSessionPrefFeedback({
            type: 'error',
            text: res.error || 'Unable to sign out other devices. Please verify your connection and try again.',
          });
          dispatchActivityPagination({ type: 'mutation_refresh' });
        }
      } else {
        setConfirmSessionAction(null);
        await signOutAllSessions();
      }
    } catch {
      setConfirmSessionAction(null);
      setSessionPrefFeedback({
        type: 'error',
        text: 'An unexpected error occurred while processing the session action.',
      });
    } finally {
      sessionActionInFlightRef.current = false;
      setIsProcessingSessionAction(false);
    }
  };

  const formattedExpiryIST = sessionMetadata?.expiresAt
    ? formatDateTimeIST(sessionMetadata.expiresAt)
    : null;
  const formattedExpiryUTC = sessionMetadata?.expiresAt
    ? `${new Date(sessionMetadata.expiresAt).toISOString().replace('T', ' ').slice(0, 19)} UTC`
    : null;

  return (
    <div className="space-y-6 max-w-4xl">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-slate-200 dark:border-slate-800">
        <div>
          <h1 className="text-xl font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2">
            <User className="w-5 h-5 text-purple-600 dark:text-purple-400" />
            Operator Profile & Identity
          </h1>
          <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
            Active identity, operational callsign, assigned role tier, and authorization boundaries.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {!isEditing && (
            <Button
              variant="secondary"
              size="sm"
              onClick={handleStartEdit}
              icon={<Pencil className="w-3.5 h-3.5 text-purple-600 dark:text-cyan-400" />}
              className="text-xs cursor-pointer shadow-xs"
            >
              Edit Profile
            </Button>
          )}
          <Button
            variant="outline"
            size="sm"
            onClick={onLogout}
            icon={<LogOut className="w-3.5 h-3.5" />}
            className="text-xs text-rose-600 dark:text-rose-400 border-rose-300 dark:border-rose-900/50 hover:bg-rose-50 dark:hover:bg-rose-950/40 cursor-pointer"
          >
            Sign Out
          </Button>
        </div>
      </div>

      {/* Context Badge & Policy Notice */}
      <div className="flex items-center gap-2 flex-wrap">
        <ProvenanceBadge
          type="synthetic_demo"
          label="AUTHENTICATED OPERATOR CONTEXT"
        />
        <span className="text-xs text-slate-500 dark:text-slate-400">
          Personal details (name, callsign, title) can be customized below. Roles and account status are strictly governed by Platform Administrators.
        </span>
      </div>

      {/* Feedback Banner */}
      {statusMessage && (
        <div
          role={statusMessage.type === 'error' ? 'alert' : 'status'}
          className={`p-3 rounded-lg text-xs flex items-center justify-between gap-2 border transition ${
            statusMessage.type === 'success'
              ? 'bg-emerald-50 text-emerald-800 border-emerald-200 dark:bg-emerald-950/70 dark:text-emerald-300 dark:border-emerald-800'
              : 'bg-rose-50 text-rose-800 border-rose-200 dark:bg-rose-950/70 dark:text-rose-300 dark:border-rose-800'
          }`}
        >
          <div className="flex items-center gap-2">
            {statusMessage.type === 'success' ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
            ) : (
              <AlertTriangle className="w-4 h-4 text-rose-600 dark:text-rose-400 shrink-0" />
            )}
            <span>{statusMessage.text}</span>
          </div>
          <button
            type="button"
            onClick={() => setStatusMessage(null)}
            className="text-[11px] underline cursor-pointer shrink-0 ml-2"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Profile Overview Card */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-6 shadow-xs">
        {!isEditing ? (
          /* READ-ONLY VIEW */
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="flex items-center gap-4">
              <div className="relative group/avatar">
                <div className="w-16 h-16 rounded-full bg-slate-100 dark:bg-slate-800 border-2 border-purple-500/50 flex items-center justify-center text-lg font-bold text-purple-700 dark:text-indigo-300 font-mono overflow-hidden shrink-0 shadow-xs">
                  {currentUser.avatarUrl && !imageLoadFailed ? (
                    <img
                      src={currentUser.avatarUrl}
                      alt={currentUser.name}
                      onError={() => setImageLoadFailed(true)}
                      className="w-full h-full object-cover"
                    />
                  ) : (
                    currentUser.callsign ? currentUser.callsign.slice(0, 2) : 'OP'
                  )}
                </div>

                {/* Upload action overlay */}
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  disabled={isUploadingAvatar || isRemovingAvatar}
                  className="absolute -bottom-1 -right-1 p-1.5 rounded-full bg-purple-600 hover:bg-purple-700 text-white shadow-md transition cursor-pointer border-2 border-white dark:border-slate-900 disabled:opacity-50"
                  title="Upload profile photo (JPEG, PNG, WebP • Max 2 MB)"
                  aria-label="Upload operator profile photo"
                >
                  <Camera className="w-3.5 h-3.5" />
                </button>
              </div>

              <div>
                <div className="flex items-center gap-2 flex-wrap">
                  <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">{currentUser.name}</h2>
                  <span className="px-2 py-0.5 text-xs font-mono font-bold rounded bg-indigo-50 text-indigo-800 border border-indigo-200 dark:bg-indigo-950 dark:text-cyan-300 dark:border-indigo-800">
                    {formatDisplayPlatformUserId(currentUser.platformUserId, currentUser.accountStatus)}
                  </span>
                  <span className="px-2 py-0.5 text-xs font-mono font-bold rounded bg-purple-50 text-purple-700 border border-purple-200 dark:bg-purple-950 dark:text-purple-300 dark:border-purple-800">
                    {currentUser.callsign}
                  </span>
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5 font-medium">
                  {displayTitle}
                </p>
                <p className="text-xs text-slate-500 flex items-center gap-1 mt-0.5">
                  <Mail className="w-3 h-3" />
                  {currentUser.email}
                </p>

                {/* Photo management actions */}
                <div className="flex items-center gap-3 mt-1.5">
                  <button
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    disabled={isUploadingAvatar || isRemovingAvatar}
                    className="text-[11px] text-purple-600 dark:text-cyan-400 hover:underline flex items-center gap-1 cursor-pointer font-medium disabled:opacity-50"
                  >
                    <Upload className="w-3 h-3" />
                    {currentUser.avatarUrl ? 'Change Photo' : 'Upload Photo'}
                  </button>

                  {currentUser.avatarUrl && (
                    <button
                      type="button"
                      onClick={handleRemoveAvatar}
                      disabled={isUploadingAvatar || isRemovingAvatar}
                      className="text-[11px] text-rose-600 dark:text-rose-400 hover:underline flex items-center gap-1 cursor-pointer font-medium disabled:opacity-50"
                    >
                      <Trash2 className="w-3 h-3" />
                      {isRemovingAvatar ? 'Removing...' : 'Remove Photo'}
                    </button>
                  )}
                </div>
              </div>
            </div>

            <div className="flex flex-col sm:items-end gap-1">
              <div className="flex items-center gap-1.5 text-xs text-emerald-700 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-950/60 px-2.5 py-1 rounded border border-emerald-200 dark:border-emerald-800">
                <CheckCircle2 className="w-3.5 h-3.5" />
                Status: <span className="font-semibold uppercase">{currentUser.accountStatus || 'approved'}</span>
              </div>
              <span className="text-xs text-slate-800 dark:text-slate-200 font-mono font-semibold">
                User ID: {formatDisplayPlatformUserId(currentUser.platformUserId, currentUser.accountStatus)}
              </span>
              <span className="text-[10px] text-slate-400 dark:text-slate-500 font-mono">
                Auth UUID: {currentUser.id}
              </span>
            </div>
          </div>
        ) : (
          /* EDIT PROFILE FORM */
          <form onSubmit={handleSaveProfile} className="space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 pb-3 border-b border-slate-200 dark:border-slate-800">
              <div className="flex items-center gap-2">
                <Pencil className="w-4 h-4 text-purple-600 dark:text-cyan-400" />
                <h2 className="text-sm font-bold text-slate-900 dark:text-slate-100">
                  Edit Personal Information
                </h2>
              </div>
              <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                Updates sync immediately across workspace header and profile views
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              {/* Full Name Input */}
              <div className="space-y-1">
                <label
                  htmlFor="profile-name"
                  className="block text-xs font-semibold text-slate-700 dark:text-slate-300"
                >
                  Full Name <span className="text-rose-500">*</span>
                </label>
                <input
                  id="profile-name"
                  type="text"
                  value={formData.name}
                  onChange={(e) => handleFieldChange('name', e.target.value)}
                  maxLength={60}
                  required
                  disabled={isSaving}
                  aria-invalid={Boolean(fieldErrors.name)}
                  aria-describedby={fieldErrors.name ? 'name-error' : undefined}
                  className={`w-full px-3 py-1.5 text-xs rounded border bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-1 transition ${
                    fieldErrors.name
                      ? 'border-rose-400 focus:ring-rose-400'
                      : 'border-slate-300 dark:border-slate-700 focus:ring-purple-500 dark:focus:ring-cyan-400'
                  }`}
                  placeholder="e.g. Alex Mercer"
                />
                {fieldErrors.name && (
                  <p id="name-error" className="text-[11px] text-rose-600 dark:text-rose-400 font-mono">
                    {fieldErrors.name}
                  </p>
                )}
                <span className="text-[10px] text-slate-400 dark:text-slate-500">
                  2–60 characters.
                </span>
              </div>

              {/* Callsign Input */}
              <div className="space-y-1">
                <label
                  htmlFor="profile-callsign"
                  className="block text-xs font-semibold text-slate-700 dark:text-slate-300"
                >
                  Operational Callsign <span className="text-rose-500">*</span>
                </label>
                <input
                  id="profile-callsign"
                  type="text"
                  value={formData.callsign}
                  onChange={(e) => handleFieldChange('callsign', e.target.value)}
                  maxLength={12}
                  required
                  disabled={isSaving}
                  aria-invalid={Boolean(fieldErrors.callsign)}
                  aria-describedby={fieldErrors.callsign ? 'callsign-error' : undefined}
                  className={`w-full px-3 py-1.5 text-xs font-mono uppercase rounded border bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-1 transition ${
                    fieldErrors.callsign
                      ? 'border-rose-400 focus:ring-rose-400'
                      : 'border-slate-300 dark:border-slate-700 focus:ring-purple-500 dark:focus:ring-cyan-400'
                  }`}
                  placeholder="e.g. SPECTER-1"
                />
                {fieldErrors.callsign && (
                  <p id="callsign-error" className="text-[11px] text-rose-600 dark:text-rose-400 font-mono">
                    {fieldErrors.callsign}
                  </p>
                )}
                <span className="text-[10px] text-slate-400 dark:text-slate-500">
                  2–12 uppercase alphanumeric characters, hyphens or underscores.
                </span>
              </div>

              {/* Professional Title Input */}
              <div className="space-y-1 sm:col-span-2">
                <label
                  htmlFor="profile-title"
                  className="block text-xs font-semibold text-slate-700 dark:text-slate-300"
                >
                  Professional Title <span className="text-rose-500">*</span>
                </label>
                <input
                  id="profile-title"
                  type="text"
                  value={formData.title}
                  onChange={(e) => handleFieldChange('title', e.target.value)}
                  maxLength={60}
                  required
                  disabled={isSaving}
                  aria-invalid={Boolean(fieldErrors.title)}
                  aria-describedby={fieldErrors.title ? 'title-error' : undefined}
                  className={`w-full px-3 py-1.5 text-xs rounded border bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-1 transition ${
                    fieldErrors.title
                      ? 'border-rose-400 focus:ring-rose-400'
                      : 'border-slate-300 dark:border-slate-700 focus:ring-purple-500 dark:focus:ring-cyan-400'
                  }`}
                  placeholder="e.g. Lead Detection Engineer"
                />
                {fieldErrors.title && (
                  <p id="title-error" className="text-[11px] text-rose-600 dark:text-rose-400 font-mono">
                    {fieldErrors.title}
                  </p>
                )}
                <span className="text-[10px] text-slate-400 dark:text-slate-500">
                  2–60 characters. Custom titles are strictly preserved across platform approvals.
                </span>
              </div>

              {/* Protected Read-only Metadata Displays */}
              <div className="p-2.5 bg-slate-100/70 dark:bg-slate-950/50 rounded border border-slate-200 dark:border-slate-800 text-[11px] flex flex-wrap items-center justify-between gap-1 sm:col-span-2">
                <div className="flex items-center gap-2 text-slate-600 dark:text-slate-400 min-w-0">
                  <Lock className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                  <span>
                    User ID:{' '}
                    <strong className="text-indigo-700 dark:text-cyan-300 font-mono">
                      {formatDisplayPlatformUserId(currentUser.platformUserId, currentUser.accountStatus)}
                    </strong>
                  </span>
                </div>
                <span className="text-[10px] font-mono text-slate-400">System-Assigned &bull; Immutable</span>
              </div>

              <div className="p-2.5 bg-slate-100/70 dark:bg-slate-950/50 rounded border border-slate-200 dark:border-slate-800 text-[11px] flex flex-wrap items-center justify-between gap-1">
                <div className="flex items-center gap-2 text-slate-600 dark:text-slate-400 min-w-0">
                  <Lock className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                  <span className="truncate">Email (Identity): <strong className="text-slate-800 dark:text-slate-200 font-mono">{currentUser.email}</strong></span>
                </div>
                <span className="text-[10px] font-mono text-slate-400">Protected Auth Column</span>
              </div>

              <div className="p-2.5 bg-slate-100/70 dark:bg-slate-950/50 rounded border border-slate-200 dark:border-slate-800 text-[11px] flex flex-wrap items-center justify-between gap-1">
                <div className="flex items-center gap-2 text-slate-600 dark:text-slate-400 min-w-0">
                  <Lock className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                  <span>Role Tier: <strong className="text-purple-700 dark:text-cyan-300 font-mono">{roleMeta?.label}</strong></span>
                </div>
                <span className="text-[10px] font-mono text-slate-400">Governance Governed</span>
              </div>
            </div>

            {/* Form Actions: Save & Cancel */}
            <div className="flex items-center justify-end gap-2.5 pt-3 border-t border-slate-200 dark:border-slate-800">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={handleCancelEdit}
                disabled={isSaving}
                icon={<X className="w-3.5 h-3.5" />}
                className="text-xs cursor-pointer"
              >
                Cancel
              </Button>

              <Button
                type="submit"
                variant="primary"
                size="sm"
                disabled={isSaving}
                icon={isSaving ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Save className="w-3.5 h-3.5" />}
                className="text-xs bg-purple-600 hover:bg-purple-700 dark:bg-purple-600 dark:hover:bg-purple-500 text-white cursor-pointer shadow-xs"
              >
                {isSaving ? 'Saving...' : 'Save Profile'}
              </Button>
            </div>
          </form>
        )}

        {/* Detailed Metadata Grid */}
        <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-4 text-xs pt-4 border-t border-slate-200 dark:border-slate-800">
          <div className="p-3 bg-slate-50 dark:bg-slate-950/60 rounded border border-slate-200 dark:border-slate-800 space-y-1">
            <span className="text-[11px] text-slate-500 block">Platform User ID</span>
            <span className="font-mono font-bold text-indigo-700 dark:text-cyan-300 block">
              {formatDisplayPlatformUserId(currentUser.platformUserId, currentUser.accountStatus)}
            </span>
            <span className="text-[10px] text-slate-500 dark:text-slate-400 block">
              {isValidPlatformUserId(currentUser.platformUserId)
                ? 'Immutable across edits & role changes'
                : 'Assigned automatically on approval'}
            </span>
          </div>

          <div className="p-3 bg-slate-50 dark:bg-slate-950/60 rounded border border-slate-200 dark:border-slate-800 space-y-1">
            <span className="text-[11px] text-slate-500 block">Operational Role</span>
            <span className="font-semibold text-slate-800 dark:text-slate-200 block">{roleMeta?.label || currentUser.role}</span>
            <span className="text-[10px] text-slate-500 dark:text-slate-400 block">{roleMeta?.badge}</span>
          </div>

          <div className="p-3 bg-slate-50 dark:bg-slate-950/60 rounded border border-slate-200 dark:border-slate-800 space-y-1">
            <span className="text-[11px] text-slate-500 block">Governance Approval</span>
            <span className="font-semibold text-slate-800 dark:text-slate-200 block">
              {currentUser.approvedBy ? `Approved by ${currentUser.approvedBy}` : 'Pre-approved System Persona'}
            </span>
            <span className="text-[10px] text-slate-500 dark:text-slate-400 block font-mono">
              {currentUser.approvedAt ? new Date(currentUser.approvedAt).toLocaleDateString() : 'Baseline'}
            </span>
          </div>

          <div className="p-3 bg-slate-50 dark:bg-slate-950/60 rounded border border-slate-200 dark:border-slate-800 space-y-1">
            <span className="text-[11px] text-slate-500 block">Audit Binding</span>
            <span className="font-mono text-slate-700 dark:text-slate-300 block truncate">
              {currentUser.lastAuditId || 'AUD-BOOTSTRAP-INITIAL'}
            </span>
            <span className="text-[10px] text-slate-500 dark:text-slate-400 block">Bound Governance Record</span>
          </div>
        </div>

        {/* Operational Permissions List */}
        <div className="space-y-3 pt-4 border-t border-slate-200 dark:border-slate-800">
          <h3 className="text-xs font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
            <Shield className="w-3.5 h-3.5 text-purple-600 dark:text-indigo-400" />
            Granted Role Capabilities (Least Privilege RBAC)
          </h3>
          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-2">
            {permissions.map((perm) => (
              <div
                key={perm}
                className="p-2 bg-slate-50 dark:bg-slate-950/40 rounded border border-slate-200 dark:border-slate-800 text-[11px] font-mono text-slate-700 dark:text-slate-300 flex items-center gap-2"
              >
                <div className="w-1.5 h-1.5 rounded-full bg-emerald-500 dark:bg-emerald-400 shrink-0" />
                <span className="truncate">{perm}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Account Security Card (Independent Change Password Form) */}
      <section
        aria-labelledby="account-security-heading"
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-5 shadow-xs"
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h2
              id="account-security-heading"
              className="text-sm font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2"
            >
              <KeyRound className="w-4 h-4 text-purple-600 dark:text-cyan-400" />
              Account Security & Password Management
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
              Rotate your operator credential after verifying your current password.
            </p>
          </div>
          <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 flex items-center gap-1">
            <Lock className="w-3 h-3" />
            Reauthentication Required
          </span>
        </div>

        {passwordFeedback && (
          <div
            role={passwordFeedback.type === 'error' ? 'alert' : 'status'}
            className={`p-3 rounded-lg text-xs flex items-center justify-between gap-2 border transition ${
              passwordFeedback.type === 'success'
                ? 'bg-emerald-50 text-emerald-800 border-emerald-200 dark:bg-emerald-950/70 dark:text-emerald-300 dark:border-emerald-800'
                : 'bg-rose-50 text-rose-800 border-rose-200 dark:bg-rose-950/70 dark:text-rose-300 dark:border-rose-800'
            }`}
          >
            <div className="flex items-center gap-2">
              {passwordFeedback.type === 'success' ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
              ) : (
                <AlertTriangle className="w-4 h-4 text-rose-600 dark:text-rose-400 shrink-0" />
              )}
              <span>{passwordFeedback.text}</span>
            </div>
            <div className="flex items-center gap-3 shrink-0 ml-2">
              {passwordFeedback.type === 'success' && onReturnToDashboard && (
                <button
                  type="button"
                  onClick={onReturnToDashboard}
                  className="text-[11px] font-semibold text-emerald-700 dark:text-emerald-300 underline cursor-pointer"
                >
                  Return to Dashboard
                </button>
              )}
              <button
                type="button"
                onClick={() => setPasswordFeedback(null)}
                className="text-[11px] underline cursor-pointer"
              >
                Dismiss
              </button>
            </div>
          </div>
        )}

        <form onSubmit={handleChangePassword} className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {/* Current Password */}
            <div className="space-y-1 md:col-span-2">
              <label
                htmlFor="security-current-password"
                className="block text-xs font-semibold text-slate-700 dark:text-slate-300"
              >
                Current Password <span className="text-rose-500">*</span>
              </label>
              <div className="relative">
                <input
                  id="security-current-password"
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
                  className="w-full px-3 py-1.5 pr-9 text-xs rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-1 focus:ring-purple-500 dark:focus:ring-cyan-400 transition disabled:opacity-60"
                />
                <button
                  type="button"
                  onClick={() => setShowCurrentPassword((prev) => !prev)}
                  disabled={isChangingPassword}
                  aria-label={showCurrentPassword ? 'Hide current password' : 'Show current password'}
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
                htmlFor="security-new-password"
                className="block text-xs font-semibold text-slate-700 dark:text-slate-300"
              >
                New Password <span className="text-rose-500">*</span>
              </label>
              <div className="relative">
                <input
                  id="security-new-password"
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
                  aria-describedby="password-strength-meter password-requirements-list"
                  className="w-full px-3 py-1.5 pr-9 text-xs rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-1 focus:ring-purple-500 dark:focus:ring-cyan-400 transition disabled:opacity-60"
                />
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

              {/* Password Strength Indicator */}
              <div id="password-strength-meter" className="pt-1 space-y-1">
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-slate-500 dark:text-slate-400">
                    Password Strength
                  </span>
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
                htmlFor="security-confirm-password"
                className="block text-xs font-semibold text-slate-700 dark:text-slate-300"
              >
                Confirm New Password <span className="text-rose-500">*</span>
              </label>
              <div className="relative">
                <input
                  id="security-confirm-password"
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
                  className={`w-full px-3 py-1.5 pr-9 text-xs rounded border bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-1 transition disabled:opacity-60 ${
                    passwordsMismatch
                      ? 'border-rose-400 focus:ring-rose-400'
                      : passwordsMatch
                      ? 'border-emerald-400 dark:border-emerald-600 focus:ring-emerald-500'
                      : 'border-slate-300 dark:border-slate-700 focus:ring-purple-500 dark:focus:ring-cyan-400'
                  }`}
                />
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
          </div>

          {/* Live Password Requirements Checklist */}
          <div
            id="password-requirements-list"
            className="p-3 bg-slate-50 dark:bg-slate-950/60 rounded border border-slate-200 dark:border-slate-800 space-y-2"
          >
            <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
              Password Security Requirements
            </div>
            <ul className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-[11px]">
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
                    className={`w-3.5 h-3.5 shrink-0 ${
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

          {/* Form Submit */}
          <div className="flex items-center justify-end pt-2 border-t border-slate-200 dark:border-slate-800">
            <Button
              type="submit"
              variant="primary"
              size="sm"
              isLoading={isChangingPassword}
              disabled={isChangingPassword}
              icon={<KeyRound className="w-3.5 h-3.5" />}
              className="text-xs cursor-pointer shadow-xs"
            >
              {isChangingPassword ? 'Updating Password...' : 'Update Password'}
            </Button>
          </div>
        </form>
      </section>

      {/* Sessions & Preferences Card */}
      <section
        aria-labelledby="sessions-preferences-heading"
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-6 shadow-xs"
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h2
              id="sessions-preferences-heading"
              className="text-sm font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2"
            >
              <Monitor className="w-4 h-4 text-purple-600 dark:text-cyan-400" />
              Sessions &amp; Preferences
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
              Inspect active session context, revoke remote sessions, and manage browser persistence and theme preferences.
            </p>
          </div>
          <span
            className={`text-[11px] font-mono px-2 py-0.5 rounded border inline-flex items-center gap-1.5 w-fit ${
              sessionMetadata?.mode === 'live_supabase'
                ? 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/60 dark:text-emerald-300 dark:border-emerald-800'
                : 'bg-amber-50 text-amber-800 border-amber-200 dark:bg-amber-950/60 dark:text-amber-300 dark:border-amber-800'
            }`}
          >
            <span
              className={`w-1.5 h-1.5 rounded-full ${
                sessionMetadata?.mode === 'live_supabase' ? 'bg-emerald-500' : 'bg-amber-500'
              }`}
            />
            {sessionMetadata?.mode === 'live_supabase' ? 'Live Supabase Session' : 'Offline Demo Session'}
          </span>
        </div>

        {sessionPrefFeedback && (
          <div
            role={sessionPrefFeedback.type === 'error' ? 'alert' : 'status'}
            className={`p-3 rounded-lg text-xs flex items-center justify-between gap-2 border transition ${
              sessionPrefFeedback.type === 'success'
                ? 'bg-emerald-50 text-emerald-800 border-emerald-200 dark:bg-emerald-950/70 dark:text-emerald-300 dark:border-emerald-800'
                : 'bg-rose-50 text-rose-800 border-rose-200 dark:bg-rose-950/70 dark:text-rose-300 dark:border-rose-800'
            }`}
          >
            <div className="flex items-center gap-2">
              {sessionPrefFeedback.type === 'success' ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
              ) : (
                <AlertTriangle className="w-4 h-4 text-rose-600 dark:text-rose-400 shrink-0" />
              )}
              <span>{sessionPrefFeedback.text}</span>
            </div>
            <button
              type="button"
              onClick={() => setSessionPrefFeedback(null)}
              className="text-[11px] underline cursor-pointer shrink-0 ml-2"
            >
              Dismiss
            </button>
          </div>
        )}

        {/* Active Session Information */}
        <div className="space-y-3">
          <h3 className="text-xs font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
            <Shield className="w-3.5 h-3.5 text-purple-600 dark:text-cyan-400" />
            Current Authenticated Session
          </h3>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            <div className="p-3 bg-slate-50 dark:bg-slate-950/60 rounded border border-slate-200 dark:border-slate-800 space-y-1">
              <span className="text-[11px] text-slate-500 block">Authentication Mode</span>
              <span className="font-semibold text-slate-800 dark:text-slate-200 block">
                {sessionMetadata?.mode === 'live_supabase' ? 'Live Supabase Auth' : 'Offline Demo Mode'}
              </span>
              <span className="text-[10px] text-slate-500 dark:text-slate-400 block">
                {sessionMetadata?.mode === 'live_supabase'
                  ? 'Verified token-backed session'
                  : 'Local sandbox persona'}
              </span>
            </div>

            <div className="p-3 bg-slate-50 dark:bg-slate-950/60 rounded border border-slate-200 dark:border-slate-800 space-y-1">
              <span className="text-[11px] text-slate-500 block">Operator Identity</span>
              <span className="font-semibold text-slate-800 dark:text-slate-200 block truncate">
                {sessionMetadata?.userEmail || currentUser.email}
              </span>
              <span className="text-[10px] font-mono text-slate-500 dark:text-slate-400 block truncate">
                {sessionMetadata?.userId || currentUser.id}
              </span>
            </div>

            <div className="p-3 bg-slate-50 dark:bg-slate-950/60 rounded border border-slate-200 dark:border-slate-800 space-y-1">
              <span className="text-[11px] text-slate-500 block">Storage Persistence</span>
              <span className="font-semibold text-slate-800 dark:text-slate-200 block">
                {sessionMetadata?.persistenceMode === 'local'
                  ? 'This Browser (Local)'
                  : 'This Session Only'}
              </span>
              <span className="text-[10px] font-mono text-slate-500 dark:text-slate-400 block">
                {sessionMetadata?.persistenceMode === 'local' ? 'localStorage' : 'sessionStorage'}
              </span>
            </div>

            <div className="p-3 bg-slate-50 dark:bg-slate-950/60 rounded border border-slate-200 dark:border-slate-800 space-y-1">
              <span className="text-[11px] text-slate-500 block">Session Token Expiry</span>
              {formattedExpiryIST ? (
                <>
                  <span className="font-semibold text-slate-800 dark:text-slate-200 block">
                    {formattedExpiryIST}
                  </span>
                  <span className="text-[10px] font-mono text-slate-500 dark:text-slate-400 block">
                    {formattedExpiryUTC}
                  </span>
                </>
              ) : (
                <>
                  <span className="font-semibold text-slate-700 dark:text-slate-300 block">
                    Not available
                  </span>
                  <span className="text-[10px] text-slate-500 dark:text-slate-400 block">
                    {sessionMetadata?.mode === 'live_supabase'
                      ? 'Awaiting active token metadata'
                      : 'Unavailable in offline demo mode'}
                  </span>
                </>
              )}
            </div>
          </div>

          <p className="text-[11px] text-slate-500 dark:text-slate-400">
            Session inspection displays verified metadata for the active browser context only. Individual remote device lists, IP addresses, and login history are not fabricated by the client.
          </p>
        </div>

        {/* Session Revocation Actions */}
        <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h3 className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                Remote Session Controls
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                Revoke other browser sessions while staying signed in here, or terminate every active session globally.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={isProcessingSessionAction}
                onClick={() => {
                  setSessionPrefFeedback(null);
                  setConfirmSessionAction('others');
                }}
                icon={<Monitor className="w-3.5 h-3.5" />}
                className="text-xs cursor-pointer"
              >
                Sign Out Other Devices
              </Button>
              <Button
                type="button"
                variant="danger"
                size="sm"
                disabled={isProcessingSessionAction}
                onClick={() => {
                  setSessionPrefFeedback(null);
                  setConfirmSessionAction('global');
                }}
                icon={<LogOut className="w-3.5 h-3.5" />}
                className="text-xs cursor-pointer"
              >
                Sign Out Everywhere
              </Button>
            </div>
          </div>
        </div>

        {/* Workspace Preferences Grid */}
        <div className="pt-4 border-t border-slate-200 dark:border-slate-800 grid grid-cols-1 lg:grid-cols-3 gap-4">
          {/* Persistence Mode Preference */}
          <div className="p-3.5 bg-slate-50 dark:bg-slate-950/60 rounded border border-slate-200 dark:border-slate-800 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                <HardDrive className="w-3.5 h-3.5 text-purple-600 dark:text-cyan-400" />
                Session Persistence
              </span>
              <span className="text-[10px] font-mono text-slate-500 dark:text-slate-400">
                {rememberMe ? 'local' : 'session'}
              </span>
            </div>
            <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
              Choose whether your active session persists across browser restarts or ends when the tab closes.
            </p>
            <div
              role="group"
              aria-label="Session persistence mode"
              className="grid grid-cols-2 gap-1.5 p-1 bg-slate-200/70 dark:bg-slate-900 rounded-lg border border-slate-300/70 dark:border-slate-800"
            >
              <button
                type="button"
                aria-pressed={rememberMe}
                onClick={() => handlePersistencePreferenceChange(true)}
                className={`px-2.5 py-1.5 rounded text-[11px] font-semibold transition cursor-pointer ${
                  rememberMe
                    ? 'bg-white dark:bg-purple-900/60 text-purple-700 dark:text-cyan-300 shadow-xs border border-purple-200 dark:border-purple-500/40'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                This Browser
              </button>
              <button
                type="button"
                aria-pressed={!rememberMe}
                onClick={() => handlePersistencePreferenceChange(false)}
                className={`px-2.5 py-1.5 rounded text-[11px] font-semibold transition cursor-pointer ${
                  !rememberMe
                    ? 'bg-white dark:bg-purple-900/60 text-purple-700 dark:text-cyan-300 shadow-xs border border-purple-200 dark:border-purple-500/40'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                This Session Only
              </button>
            </div>
          </div>

          {/* Shared Theme Preference */}
          <div className="p-3.5 bg-slate-50 dark:bg-slate-950/60 rounded border border-slate-200 dark:border-slate-800 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                {theme === 'dark' ? (
                  <Moon className="w-3.5 h-3.5 text-cyan-400" />
                ) : (
                  <Sun className="w-3.5 h-3.5 text-amber-500" />
                )}
                Visual Theme
              </span>
              <span className="text-[10px] font-mono text-slate-500 dark:text-slate-400 uppercase">
                {theme}
              </span>
            </div>
            <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
              Synchronizes immediately with the header theme switch and across open KRYPTRION browser tabs.
            </p>
            <div
              role="group"
              aria-label="Workspace visual theme"
              className="grid grid-cols-2 gap-1.5 p-1 bg-slate-200/70 dark:bg-slate-900 rounded-lg border border-slate-300/70 dark:border-slate-800"
            >
              <button
                type="button"
                aria-pressed={theme === 'light'}
                onClick={() => handleThemePreferenceChange('light')}
                className={`px-2.5 py-1.5 rounded text-[11px] font-semibold transition cursor-pointer flex items-center justify-center gap-1.5 ${
                  theme === 'light'
                    ? 'bg-white text-purple-700 shadow-xs border border-purple-200'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                <Sun className="w-3.5 h-3.5" />
                Light
              </button>
              <button
                type="button"
                aria-pressed={theme === 'dark'}
                onClick={() => handleThemePreferenceChange('dark')}
                className={`px-2.5 py-1.5 rounded text-[11px] font-semibold transition cursor-pointer flex items-center justify-center gap-1.5 ${
                  theme === 'dark'
                    ? 'bg-purple-900/60 text-cyan-300 shadow-xs border border-purple-500/40'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                }`}
              >
                <Moon className="w-3.5 h-3.5" />
                Dark
              </button>
            </div>
          </div>

          {/* Read-Only Timezone Standard */}
          <div className="p-3.5 bg-slate-50 dark:bg-slate-950/60 rounded border border-slate-200 dark:border-slate-800 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-800 dark:text-slate-200 flex items-center gap-1.5">
                <Globe className="w-3.5 h-3.5 text-purple-600 dark:text-cyan-400" />
                Operational Timezone
              </span>
              <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-200/80 dark:bg-slate-800 text-slate-600 dark:text-slate-300">
                READ-ONLY
              </span>
            </div>
            <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
              <Clock className="w-3.5 h-3.5 text-slate-400 shrink-0" />
              <span>{IST_TIMEZONE} (IST)</span>
            </div>
            <div className="text-[11px] font-mono text-slate-600 dark:text-slate-400 space-y-0.5">
              <div>Display: {clockSnapshot.ist}</div>
              <div>Reference: {clockSnapshot.utc}</div>
            </div>
            <p className="text-[10px] text-slate-500 dark:text-slate-400 leading-relaxed">
              Workspace clocks standardize on IST with UTC backend audit storage.
            </p>
          </div>
        </div>
      </section>

      {/* Account Activity Card */}
      <section
        aria-labelledby="account-activity-heading"
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 space-y-5 shadow-xs"
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h2
              id="account-activity-heading"
              className="text-sm font-bold text-slate-900 dark:text-slate-100 flex items-center gap-2"
            >
              <History className="w-4 h-4 text-purple-600 dark:text-cyan-400" />
              Account Activity History
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
              Immutable personal history for account lifecycle transitions, profile updates, credential security, and verified session events.
            </p>
          </div>

          <div className="flex items-center gap-2 flex-wrap">
            <label htmlFor="account-activity-category" className="sr-only">
              Filter account activity by category
            </label>
            <select
              id="account-activity-category"
              value={activityCategory}
              onChange={(e) => {
                dispatchActivityPagination({
                  type: 'category',
                  category: e.target.value as AccountActivityCategory | 'all',
                });
              }}
              disabled={isLoadingActivity}
              className="px-2.5 py-1.5 text-xs rounded border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 text-slate-800 dark:text-slate-200 focus:outline-none focus:ring-1 focus:ring-purple-500 dark:focus:ring-cyan-400 disabled:opacity-60 cursor-pointer"
            >
              <option value="all">All Categories</option>
              <option value="account_lifecycle">Account Lifecycle</option>
              <option value="profile">Profile &amp; Photo</option>
              <option value="security">Account Security</option>
              <option value="session">Sessions</option>
            </select>

            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => dispatchActivityPagination({ type: 'refresh' })}
              disabled={isLoadingActivity}
              icon={
                <RefreshCw
                  className={`w-3.5 h-3.5 ${isLoadingActivity ? 'animate-spin' : ''}`}
                />
              }
              className="text-xs cursor-pointer"
            >
              Refresh
            </Button>
          </div>
        </div>

        {/* Loading State */}
        {isLoadingActivity && (
          <div role="status" aria-live="polite" className="space-y-2.5">
            <span className="sr-only">Loading account activity history...</span>
            {[1, 2, 3].map((row) => (
              <div
                key={row}
                className="p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-950/50 animate-pulse flex items-center justify-between gap-4"
              >
                <div className="space-y-2 flex-1">
                  <div className="h-3.5 w-2/3 bg-slate-200 dark:bg-slate-800 rounded" />
                  <div className="h-2.5 w-1/3 bg-slate-200 dark:bg-slate-800 rounded" />
                </div>
                <div className="h-3 w-28 bg-slate-200 dark:bg-slate-800 rounded shrink-0" />
              </div>
            ))}
          </div>
        )}

        {/* Error State with Retry */}
        {!isLoadingActivity && activityError && (
          <div
            role="alert"
            className="p-4 rounded-lg border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/60 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
          >
            <div className="flex items-start gap-2.5 text-xs text-rose-800 dark:text-rose-200">
              <AlertTriangle className="w-4 h-4 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5" />
              <div>
                <div className="font-semibold">Unable to load account activity</div>
                <div className="mt-0.5 text-rose-700 dark:text-rose-300">{activityError}</div>
              </div>
            </div>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => dispatchActivityPagination({ type: 'retry' })}
              icon={<RefreshCw className="w-3.5 h-3.5" />}
              className="text-xs shrink-0 cursor-pointer border-rose-300 dark:border-rose-700 text-rose-700 dark:text-rose-200"
            >
              Retry
            </Button>
          </div>
        )}

        {/* Empty State */}
        {!isLoadingActivity && !activityError && activityItems.length === 0 && (
          <div className="p-6 rounded-lg border border-dashed border-slate-300 dark:border-slate-700 bg-slate-50/60 dark:bg-slate-950/40 text-center space-y-1.5">
            <History className="w-5 h-5 text-slate-400 dark:text-slate-500 mx-auto" />
            <p className="text-xs font-semibold text-slate-800 dark:text-slate-200">
              {activitySourceMode === 'offline_demo'
                ? 'Account activity history unavailable in offline demo mode'
                : 'No account activity events recorded yet'}
            </p>
            <p className="text-[11px] text-slate-500 dark:text-slate-400 max-w-lg mx-auto">
              {activitySourceMode === 'offline_demo'
                ? 'Persistent account activity tracking uses verified database triggers and server-side security verification on a live Supabase connection. Demo mode never fabricates login or security logs.'
                : activityCategory === 'all'
                  ? 'Verified account lifecycle transitions, profile updates, photo changes, password updates, and session actions will appear here.'
                  : `No events were found under the ${ACCOUNT_ACTIVITY_CATEGORY_LABELS[activityCategory]} filter.`}
            </p>
          </div>
        )}

        {/* Activity Feed */}
        {!isLoadingActivity && !activityError && activityItems.length > 0 && (
          <div className="space-y-3">
            <ul className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
              {activityItems.map((entry) => {
                const isSuccess = entry.eventStatus === 'success';
                const istTimestamp = formatDateTimeIST(entry.createdAt);
                const parsedDate = new Date(entry.createdAt);
                const utcTimestamp = !Number.isNaN(parsedDate.getTime())
                  ? `${parsedDate.toISOString().replace('T', ' ').slice(0, 19)} UTC`
                  : null;
                const changedFields = Array.isArray(entry.metadata?.changedFields)
                  ? entry.metadata.changedFields.filter((f): f is string => typeof f === 'string')
                  : [];

                return (
                  <li
                    key={entry.id}
                    className="p-3.5 bg-slate-50/40 dark:bg-slate-950/40 hover:bg-slate-50 dark:hover:bg-slate-950/70 transition flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                  >
                    <div className="flex items-start gap-3 min-w-0">
                      <div className="mt-0.5 shrink-0">
                        {isSuccess ? (
                          <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                        ) : (
                          <AlertTriangle className="w-4 h-4 text-rose-600 dark:text-rose-400" />
                        )}
                      </div>
                      <div className="space-y-1 min-w-0">
                        <p className="text-xs font-medium text-slate-900 dark:text-slate-100">
                          {entry.eventDescription}
                        </p>
                        <div className="flex items-center gap-1.5 flex-wrap text-[10px]">
                          <span className="px-1.5 py-0.5 rounded bg-slate-200/70 dark:bg-slate-800 text-slate-700 dark:text-slate-300 font-medium">
                            {ACCOUNT_ACTIVITY_CATEGORY_LABELS[entry.eventCategory]}
                          </span>
                          <span
                            className={`px-1.5 py-0.5 rounded font-mono font-semibold uppercase border ${
                              isSuccess
                                ? 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/60 dark:text-emerald-300 dark:border-emerald-800'
                                : 'bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-950/60 dark:text-rose-300 dark:border-rose-800'
                            }`}
                          >
                            {isSuccess ? 'Success' : 'Failure'}
                          </span>
                          {changedFields.length > 0 && (
                            <span className="px-1.5 py-0.5 rounded font-mono bg-purple-50 text-purple-700 border border-purple-200 dark:bg-indigo-950/60 dark:text-indigo-300 dark:border-indigo-800">
                              Fields: {changedFields.join(', ')}
                            </span>
                          )}
                          {typeof entry.metadata?.authMethod === 'string' && (
                            <span className="px-1.5 py-0.5 rounded font-mono bg-slate-100 text-slate-600 border border-slate-200 dark:bg-slate-900 dark:text-slate-400 dark:border-slate-700">
                              Method: {entry.metadata.authMethod}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>

                    <div className="sm:text-right shrink-0 pl-7 sm:pl-0 space-y-0.5">
                      <div className="text-[11px] font-medium text-slate-700 dark:text-slate-300 flex sm:justify-end items-center gap-1">
                        <Clock className="w-3 h-3 text-slate-400 shrink-0" />
                        <span>{istTimestamp}</span>
                      </div>
                      {utcTimestamp && (
                        <div className="text-[10px] font-mono text-slate-500 dark:text-slate-400">
                          {utcTimestamp}
                        </div>
                      )}
                    </div>
                  </li>
                );
              })}
            </ul>

            {/* Pagination Footer */}
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pt-1 text-[11px] text-slate-600 dark:text-slate-400">
              <span>
                Showing {(activityPage - 1) * DEFAULT_ACCOUNT_ACTIVITY_PAGE_SIZE + 1}–
                {(activityPage - 1) * DEFAULT_ACCOUNT_ACTIVITY_PAGE_SIZE + activityItems.length} of{' '}
                {activityTotalCount} verified {activityTotalCount === 1 ? 'event' : 'events'}
              </span>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={activityPage <= 1 || isLoadingActivity}
                  onClick={() => dispatchActivityPagination({ type: 'previous' })}
                  icon={<ChevronLeft className="w-3.5 h-3.5" />}
                  className="text-xs cursor-pointer"
                >
                  Previous
                </Button>
                <span className="font-mono text-[11px] px-1">
                  Page {activityPage} of{' '}
                  {Math.max(1, Math.ceil(activityTotalCount / DEFAULT_ACCOUNT_ACTIVITY_PAGE_SIZE))}
                </span>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={!activityHasMore || isLoadingActivity}
                  onClick={() =>
                    dispatchActivityPagination({ type: 'next', hasMore: activityHasMore })
                  }
                  className="text-xs cursor-pointer flex items-center gap-1"
                >
                  <span>Next</span>
                  <ChevronRight className="w-3.5 h-3.5" />
                </Button>
              </div>
            </div>
          </div>
        )}

        {/* Honest Limitations Notice */}
        <p className="text-[11px] text-slate-500 dark:text-slate-400 pt-2 border-t border-slate-200 dark:border-slate-800 leading-relaxed">
          Activity records strictly cover your own authenticated account events and exclude operational SOC audit logs, client-only UI toggles (such as theme or browser persistence switches), and unverified reset-email dispatches. Client IP addresses and device fingerprints are not collected or fabricated.
        </p>
      </section>

      {/* Session Action Confirmation Modal */}
      <Modal
        isOpen={confirmSessionAction !== null}
        onClose={() => {
          if (!isProcessingSessionAction) {
            setConfirmSessionAction(null);
          }
        }}
        title={
          confirmSessionAction === 'global'
            ? 'Confirm Global Sign Out'
            : 'Confirm Sign Out of Other Devices'
        }
        subtitle={
          confirmSessionAction === 'global'
            ? 'Terminates all active sessions including this browser'
            : 'Revokes remote sessions while preserving this browser'
        }
        maxWidth="md"
        footer={
          <>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={isProcessingSessionAction}
              onClick={() => setConfirmSessionAction(null)}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant={confirmSessionAction === 'global' ? 'danger' : 'primary'}
              size="sm"
              isLoading={isProcessingSessionAction}
              disabled={isProcessingSessionAction}
              onClick={handleExecuteConfirmedSessionAction}
            >
              {confirmSessionAction === 'global'
                ? 'Confirm Sign Out Everywhere'
                : 'Confirm Sign Out Other Devices'}
            </Button>
          </>
        }
      >
        {confirmSessionAction === 'global' ? (
          <div className="space-y-3 text-xs leading-relaxed">
            <div className="p-3 bg-rose-50 dark:bg-rose-950/60 border border-rose-200 dark:border-rose-800 rounded-lg text-rose-800 dark:text-rose-200 flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <div>
                <strong>Warning:</strong> Your current browser session will be terminated immediately along with all other signed-in devices. You will need to sign in again to resume workspace access.
              </div>
            </div>
            <p className="text-slate-600 dark:text-slate-400">
              All local and session authentication storage tokens in this browser will also be cleared.
            </p>
          </div>
        ) : (
          <div className="space-y-3 text-xs leading-relaxed">
            <p className="text-slate-700 dark:text-slate-300">
              This will revoke all other active sessions for{' '}
              <strong className="font-mono">{currentUser.email}</strong> across other browsers and devices.
            </p>
            <p className="text-slate-600 dark:text-slate-400">
              Your current session and browser storage preference (<strong className="font-mono">{rememberMe ? 'local' : 'session'}</strong>) will remain active.
            </p>
          </div>
        )}
      </Modal>

      {/* Hidden file input for avatar selection */}
      <input
        ref={fileInputRef}
        type="file"
        accept="image/jpeg,image/png,image/webp"
        onChange={handleFileSelected}
        className="hidden"
        aria-hidden="true"
      />

      {/* Avatar Image Adjustment & Crop Modal */}
      <AvatarCropModal
        isOpen={avatarModalOpen}
        onClose={handleCloseAvatarModal}
        sourceFile={previewFile}
        sourceUrl={previewUrl}
        onConfirmCrop={handleConfirmUpload}
        isUploading={isUploadingAvatar}
        externalError={avatarError}
      />
    </div>
  );
};
