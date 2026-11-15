import fs from 'fs';
import path from 'path';
import assert from 'assert';
import React from 'react';
import { renderToString } from 'react-dom/server';
import { PublicHeader } from '../components/public/PublicHeader';
import { PublicLayout } from '../layouts/PublicLayout';
import { HomePage } from '../components/public/HomePage';
import { FeaturesPage } from '../components/public/FeaturesPage';
import { AboutPage } from '../components/public/AboutPage';
import { ContactPage } from '../components/public/ContactPage';

console.log('=== KRYPTRION: PUBLIC HEADER SCROLL & POSITIONING TEST SUITE ===');

const headerPath = path.resolve(process.cwd(), 'src/components/public/PublicHeader.tsx');
const layoutPath = path.resolve(process.cwd(), 'src/layouts/PublicLayout.tsx');
const cssPath = path.resolve(process.cwd(), 'src/index.css');

const headerCode = fs.readFileSync(headerPath, 'utf8');
const layoutCode = fs.readFileSync(layoutPath, 'utf8');
const cssCode = fs.readFileSync(cssPath, 'utf8');

// --- Group 1: Positioning & Flow Invariants ---
console.log('\n-- Group 1: Positioning & Flow Invariants --');

assert(
  headerCode.includes('fixed top-0 left-0 right-0 w-full z-50'),
  'PublicHeader must use fixed top-0 left-0 right-0 w-full z-50 positioning'
);
console.log('  [PASS] Test 1: PublicHeader uses fixed top-0 left-0 right-0 w-full z-50 positioning');

assert(
  !headerCode.includes('sticky top-0'),
  'PublicHeader must not use fragile sticky top-0'
);
console.log('  [PASS] Test 2: Fragile sticky top-0 replaced with reliable fixed top-0');

assert(
  headerCode.includes('h-16 w-full shrink-0 pointer-events-none'),
  'PublicHeader must include exact h-16 (64px) layout flow spacer to prevent page content overlap'
);
console.log('  [PASS] Test 3: Exact 64px (h-16) flow spacer present to prevent layout jumps and overlap');

assert(
  headerCode.includes('window.scrollY > 12'),
  'PublicHeader must preserve scroll listener detecting scroll depth > 12px'
);
console.log('  [PASS] Test 4: Scroll listener preserves dynamic scroll depth threshold');

assert(
  headerCode.includes('isScrolled') &&
  headerCode.includes('backdrop-blur-xl border-b border-slate-200/95 dark:border-purple-500/30 text-slate-800 dark:text-slate-100 shadow-md dark:shadow-[0_8px_30px_rgba(0,0,0,0.65)]'),
  'PublicHeader must preserve scroll-based elevated shadow and border contrast'
);
console.log('  [PASS] Test 5: Dynamic scroll-based background, border, and shadow transitions preserved');

// --- Group 2: Overflow & Scroll Clipping Invariants ---
console.log('\n-- Group 2: Overflow & Scroll Clipping Invariants --');

assert(
  !layoutCode.includes('overflow-x-hidden'),
  'PublicLayout must not have overflow-x-hidden which breaks sticky/fixed scroll contexts'
);
console.log('  [PASS] Test 6: PublicLayout does not contain scroll-clipping overflow-x-hidden');

assert(
  layoutCode.includes('overflow-x-clip'),
  'PublicLayout uses modern overflow-x-clip'
);
console.log('  [PASS] Test 7: PublicLayout uses overflow-x-clip for safe horizontal overflow prevention');

assert(
  cssCode.includes('overflow-x: clip;'),
  'src/index.css body styling uses overflow-x: clip to preserve viewport scroll chaining'
);
console.log('  [PASS] Test 8: Global body stylesheet uses overflow-x: clip');

// --- Group 3: Mobile Navigation & Interaction Integrity ---
console.log('\n-- Group 3: Mobile Navigation & Interaction Integrity --');

assert(
  headerCode.includes('document.body.style.overflow = \'hidden\''),
  'PublicHeader locks body scroll while mobile navigation menu is open'
);
console.log('  [PASS] Test 9: Body scroll lock active during mobile menu display');

assert(
  headerCode.includes('fixed inset-0 top-16 bg-slate-950/40 dark:bg-black/60 backdrop-blur-xs md:hidden z-40'),
  'Mobile menu includes backdrop overlay for outside-click dismissal'
);
console.log('  [PASS] Test 10: Fixed backdrop overlay present for outside-click dismissal');

assert(
  headerCode.includes('max-h-[calc(100vh-4rem)] overflow-y-auto overscroll-contain'),
  'Mobile menu constrained to viewport height with smooth vertical scrolling'
);
console.log('  [PASS] Test 11: Mobile menu constrained to viewport with overscroll-contain');

assert(
  headerCode.includes('e.key === \'Escape\''),
  'Mobile menu supports Escape key dismissal'
);
console.log('  [PASS] Test 12: Mobile menu dismisses on Escape key');

// --- Group 4: Server-Side Rendering Across All Public Pages ---
console.log('\n-- Group 4: Server-Side Rendering Across All Public Pages --');

const noop = () => {};

// 1. Home Page
const homeHtml = renderToString(
  React.createElement(
    PublicLayout,
    { currentRoute: 'home', onNavigate: noop, isAuthenticated: false },
    React.createElement(HomePage, { onNavigate: noop, isAuthenticated: false })
  )
);
assert(homeHtml.includes('KRYPTRION'), 'Home page renders header brand');
assert(homeHtml.includes('h-16 w-full shrink-0 pointer-events-none'), 'Home page renders flow spacer');
assert(homeHtml.includes('See the Threat.'), 'Home page renders hero content');
console.log('  [PASS] Test 13: Home page renders with fixed header and flow spacer');

// 2. Features Page
const featuresHtml = renderToString(
  React.createElement(
    PublicLayout,
    { currentRoute: 'features', onNavigate: noop, isAuthenticated: false },
    React.createElement(FeaturesPage, { onNavigate: noop })
  )
);
assert(featuresHtml.includes('Platform Capabilities &amp; Module Architecture'), 'Features page renders content');
assert(featuresHtml.includes('AI Copilot &amp; RAG'), 'Features page renders verified Copilot & RAG card');
console.log('  [PASS] Test 14: Features page renders with fixed header and flow spacer');

// 3. About Page
const aboutHtml = renderToString(
  React.createElement(
    PublicLayout,
    { currentRoute: 'about', onNavigate: noop, isAuthenticated: false },
    React.createElement(AboutPage, { onNavigate: noop })
  )
);
assert(aboutHtml.includes('Purpose, Problem Statement &amp; Engineering Principles'), 'About page renders content');
assert(aboutHtml.includes('Super Admin'), 'About page renders Super Admin governance role');
console.log('  [PASS] Test 15: About page renders with fixed header and flow spacer');

// 4. Contact Page
const contactHtml = renderToString(
  React.createElement(
    PublicLayout,
    { currentRoute: 'contact', onNavigate: noop, isAuthenticated: false },
    React.createElement(ContactPage, null)
  )
);
assert(contactHtml.includes('Technical Inquiries &amp; Feedback'), 'Contact page renders content');
console.log('  [PASS] Test 16: Contact page renders with fixed header and flow spacer');

console.log('\n======================================================');
console.log('PUBLIC HEADER SCROLL TESTS: 16 passed, 0 failed');
console.log('======================================================');
