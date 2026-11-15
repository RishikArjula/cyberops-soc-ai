import React from 'react';

const BRAND_ASSETS = {
  emblemDark: '/assets/branding/kryptrion-emblem-dark.png',
  emblemLight: '/assets/branding/kryptrion-emblem-light.png',
  wordmarkDark: '/assets/branding/kryptrion-wordmark-dark.png',
  wordmarkLight: '/assets/branding/kryptrion-wordmark-light.png',
} as const;

export type BrandLogoVariant = 'horizontal' | 'emblem' | 'stacked';
export type BrandLogoSize = 'xs' | 'sm' | 'md' | 'lg' | 'xl';
export type BrandLogoTheme = 'auto' | 'light' | 'dark';

interface BrandLogoProps {
  variant?: BrandLogoVariant;
  size?: BrandLogoSize;
  theme?: BrandLogoTheme;
  badge?: string;
  badgeClassName?: string;
  subtitle?: string;
  hideBadgeOnMobile?: boolean;
  className?: string;
}

const EMBLEM_SIZE_CLASSES: Record<BrandLogoSize, string> = {
  xs: 'w-5 h-5',
  sm: 'w-8 h-8',
  md: 'w-8 h-8 sm:w-9 sm:h-9',
  lg: 'w-16 h-16 sm:w-20 sm:h-20',
  xl: 'w-24 h-24',
};

const WORDMARK_HEIGHT_CLASSES: Record<BrandLogoSize, string> = {
  xs: 'h-2.5',
  sm: 'h-3',
  md: 'h-3 sm:h-3.5',
  lg: 'h-4 sm:h-5',
  xl: 'h-5 sm:h-6',
};

export const BrandLogo: React.FC<BrandLogoProps> = ({
  variant = 'horizontal',
  size = 'md',
  theme = 'auto',
  badge,
  badgeClassName = '',
  subtitle,
  hideBadgeOnMobile = false,
  className = '',
}) => {
  const emblemSizeClass = EMBLEM_SIZE_CLASSES[size];
  const wordmarkHeightClass = WORDMARK_HEIGHT_CLASSES[size];

  const renderEmblem = () => {
    if (theme === 'dark') {
      return (
        <img
          src={BRAND_ASSETS.emblemDark}
          alt="KRYPTRION"
          draggable={false}
          className={`${emblemSizeClass} object-contain select-none shrink-0 pointer-events-none drop-shadow-[0_0_8px_rgba(168,85,247,0.35)]`}
        />
      );
    }
    if (theme === 'light') {
      return (
        <img
          src={BRAND_ASSETS.emblemLight}
          alt="KRYPTRION"
          draggable={false}
          className={`${emblemSizeClass} object-contain select-none shrink-0 pointer-events-none`}
        />
      );
    }
    return (
      <>
        <img
          src={BRAND_ASSETS.emblemLight}
          alt="KRYPTRION"
          draggable={false}
          className={`${emblemSizeClass} object-contain select-none shrink-0 pointer-events-none dark:hidden`}
        />
        <img
          src={BRAND_ASSETS.emblemDark}
          alt="KRYPTRION"
          draggable={false}
          className={`${emblemSizeClass} object-contain select-none shrink-0 pointer-events-none hidden dark:block drop-shadow-[0_0_8px_rgba(168,85,247,0.35)]`}
        />
      </>
    );
  };

  const renderWordmark = () => {
    if (theme === 'dark') {
      return (
        <img
          src={BRAND_ASSETS.wordmarkDark}
          alt="KRYPTRION"
          draggable={false}
          className={`${wordmarkHeightClass} w-auto object-contain select-none shrink-0 pointer-events-none`}
        />
      );
    }
    if (theme === 'light') {
      return (
        <img
          src={BRAND_ASSETS.wordmarkLight}
          alt="KRYPTRION"
          draggable={false}
          className={`${wordmarkHeightClass} w-auto object-contain select-none shrink-0 pointer-events-none`}
        />
      );
    }
    return (
      <>
        <img
          src={BRAND_ASSETS.wordmarkLight}
          alt="KRYPTRION"
          draggable={false}
          className={`${wordmarkHeightClass} w-auto object-contain select-none shrink-0 pointer-events-none dark:hidden`}
        />
        <img
          src={BRAND_ASSETS.wordmarkDark}
          alt="KRYPTRION"
          draggable={false}
          className={`${wordmarkHeightClass} w-auto object-contain select-none shrink-0 pointer-events-none hidden dark:block`}
        />
      </>
    );
  };

  if (variant === 'emblem') {
    return (
      <span
        className={`inline-flex items-center justify-center shrink-0 ${className}`}
        aria-label="KRYPTRION"
      >
        {renderEmblem()}
      </span>
    );
  }

  if (variant === 'stacked') {
    return (
      <div className={`inline-flex flex-col items-center justify-center gap-2 ${className}`}>
        <div className="relative flex items-center justify-center">
          {renderEmblem()}
        </div>
        <div className="flex flex-wrap items-center justify-center gap-2">
          {renderWordmark()}
          <span className="sr-only">KRYPTRION</span>
          {badge && (
            <span className={`text-[9px] font-mono font-medium tracking-tight uppercase px-1.5 py-0.5 rounded bg-purple-100/90 dark:bg-purple-950/70 text-purple-700 dark:text-cyan-300/85 border border-purple-200 dark:border-purple-600/40 leading-none inline-flex items-center self-center shadow-xs ${badgeClassName}`}>
              {badge}
            </span>
          )}
        </div>
        {subtitle && (
          <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-none font-sans">
            {subtitle}
          </p>
        )}
      </div>
    );
  }

  return (
    <div className={`inline-flex items-center gap-2.5 min-w-0 ${className}`}>
      {renderEmblem()}
      <div className="flex flex-col justify-center min-w-0">
        <div className="flex items-center gap-2 sm:gap-2.5 whitespace-nowrap">
          {renderWordmark()}
          <span className="sr-only">KRYPTRION</span>
          {badge && (
            <span
              className={`text-[9px] font-mono font-semibold tracking-wider uppercase px-2 py-0.5 rounded-full bg-purple-50 dark:bg-purple-950/70 text-purple-700 dark:text-purple-300 border border-purple-200/90 dark:border-purple-500/40 leading-none items-center self-center shrink-0 shadow-xs ${
                hideBadgeOnMobile ? 'hidden sm:inline-flex' : 'inline-flex'
              }`}
            >
              {badge}
            </span>
          )}
        </div>
        {subtitle && (
          <p className="text-[10px] text-slate-500 dark:text-slate-400 leading-none font-sans mt-1 hidden sm:block whitespace-nowrap">
            {subtitle}
          </p>
        )}
      </div>
    </div>
  );
};
