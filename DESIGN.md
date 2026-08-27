---
name: Academic Trust
colors:
  surface: '#f9f9ff'
  surface-dim: '#d3daef'
  surface-bright: '#f9f9ff'
  surface-container-lowest: '#ffffff'
  surface-container-low: '#f1f3ff'
  surface-container: '#e9edff'
  surface-container-high: '#e1e8fd'
  surface-container-highest: '#dce2f7'
  on-surface: '#141b2b'
  on-surface-variant: '#434654'
  inverse-surface: '#293040'
  inverse-on-surface: '#edf0ff'
  outline: '#737686'
  outline-variant: '#c3c5d7'
  surface-tint: '#1353d8'
  primary: '#003fb1'
  on-primary: '#ffffff'
  primary-container: '#1a56db'
  on-primary-container: '#d4dcff'
  inverse-primary: '#b5c4ff'
  secondary: '#006c49'
  on-secondary: '#ffffff'
  secondary-container: '#6cf8bb'
  on-secondary-container: '#00714d'
  tertiary: '#980014'
  on-tertiary: '#ffffff'
  tertiary-container: '#be1e26'
  on-tertiary-container: '#ffd3cf'
  error: '#ba1a1a'
  on-error: '#ffffff'
  error-container: '#ffdad6'
  on-error-container: '#93000a'
  primary-fixed: '#dbe1ff'
  primary-fixed-dim: '#b5c4ff'
  on-primary-fixed: '#00174d'
  on-primary-fixed-variant: '#003dab'
  secondary-fixed: '#6ffbbe'
  secondary-fixed-dim: '#4edea3'
  on-secondary-fixed: '#002113'
  on-secondary-fixed-variant: '#005236'
  tertiary-fixed: '#ffdad7'
  tertiary-fixed-dim: '#ffb3ad'
  on-tertiary-fixed: '#410004'
  on-tertiary-fixed-variant: '#930013'
  background: '#f9f9ff'
  on-background: '#141b2b'
  surface-variant: '#dce2f7'
typography:
  headline-xl:
    fontFamily: Inter
    fontSize: 40px
    fontWeight: '700'
    lineHeight: 48px
    letterSpacing: -0.02em
  headline-lg:
    fontFamily: Inter
    fontSize: 32px
    fontWeight: '700'
    lineHeight: 40px
    letterSpacing: -0.02em
  headline-lg-mobile:
    fontFamily: Inter
    fontSize: 24px
    fontWeight: '700'
    lineHeight: 32px
  headline-md:
    fontFamily: Inter
    fontSize: 24px
    fontWeight: '600'
    lineHeight: 32px
  headline-sm:
    fontFamily: Inter
    fontSize: 20px
    fontWeight: '600'
    lineHeight: 28px
  body-lg:
    fontFamily: Inter
    fontSize: 18px
    fontWeight: '400'
    lineHeight: 28px
  body-md:
    fontFamily: Inter
    fontSize: 16px
    fontWeight: '400'
    lineHeight: 24px
  body-sm:
    fontFamily: Inter
    fontSize: 14px
    fontWeight: '400'
    lineHeight: 20px
  label-md:
    fontFamily: Inter
    fontSize: 14px
    fontWeight: '600'
    lineHeight: 20px
  label-sm:
    fontFamily: Inter
    fontSize: 12px
    fontWeight: '500'
    lineHeight: 16px
rounded:
  sm: 0.25rem
  DEFAULT: 0.5rem
  md: 0.75rem
  lg: 1rem
  xl: 1.5rem
  full: 9999px
spacing:
  container-max: 1280px
  edge-margin-desktop: 2.5rem
  edge-margin-mobile: 1rem
  gutter: 1.5rem
  unit-xs: 0.25rem
  unit-sm: 0.5rem
  unit-md: 1rem
  unit-lg: 1.5rem
  unit-xl: 2.5rem
---

## Brand & Style

This design system is built on the principles of **Institutional Modernism**. It balances the authoritative weight of a traditional academic institution with the clarity and efficiency of a modern digital interface. The target audience includes students, faculty, and administrators who require a tool that feels reliable, stable, and cognitively light.

The visual style is characterized by **Refined Minimalism**:
- **Clarity over Ornament:** Every element serves a functional purpose. Whitespace is used aggressively to reduce cognitive load during complex tasks.
- **Stable Hierarchy:** Strong vertical alignment and consistent spacing create a sense of order and institutional permanence.
- **Subtle Sophistication:** Depth is communicated through soft, expansive shadows and layering rather than heavy borders or vibrant gradients.

## Colors

The palette is designed to induce trust and ensure long-term legibility.
- **Primary Blue (#1a56db):** Used for primary actions, active navigation states, and key brand moments. It conveys professional authority.
- **Success Green (#10b981) & Error Red (#ef4444):** These are calibrated to be "soft-bright"—highly visible for status communication but not jarring against the neutral background.
- **Neutral Stack:** The background uses a cool off-white (#f9fafb) to reduce eye strain compared to pure white, while the surface (#ffffff) provides a crisp "raised" layer for content containers.
- **Typography:** Deep charcoal (#111827) is used for maximum contrast on body text, while a muted gray (#6b7280) is reserved for secondary metadata and placeholders.

## Typography

This design system utilizes **Inter** exclusively to maintain a systematic, utilitarian aesthetic. 

- **Weight Strategy:** Headlines use Bold (700) and Semi-Bold (600) to create a clear structural anchor for pages. Body text is strictly Regular (400) for optimal block readability.
- **Optical Sizing:** Large headlines (XL and LG) feature a negative letter-spacing (-0.02em) to tighten the visual lockup, while smaller labels use standard or slightly increased tracking for clarity at small sizes.
- **Accessibility:** Line heights are generous (1.5x for body text) to ensure the interface feels spacious and approachable for academic reading.

## Layout & Spacing

The layout follows a **Fixed-Fluid Hybrid** model. Content is centered within a 1280px container on desktop, but transitions to a fluid 4-column grid on mobile devices.

- **The 8px Rhythm:** All spacing (padding, margins, gap) must be a multiple of 8px. This creates a predictable visual beat across the application.
- **Vertical Rhythm:** Sections are separated by `unit-xl` (40px) to provide "breathing room" between disparate content blocks.
- **Component Padding:** Internal card padding is set to `unit-lg` (24px) to ensure content doesn't feel cramped against the rounded corners.

## Elevation & Depth

Hierarchy is established through **Tonal Elevation** and soft shadows. The interface avoids harsh borders in favor of depth-based separation.

- **Level 0 (Background):** #f9fafb. The lowest layer. All primary page content sits on this.
- **Level 1 (Surface/Cards):** White (#ffffff) with a 1px stroke of #f3f4f6 and a "Large" shadow (Blur 25px, Y 10px, 4% Opacity Black). This is the primary container for content.
- **Level 2 (Popovers/Modals):** White (#ffffff) with a "Floating" shadow (Blur 50px, Y 20px, 8% Opacity Black). Used for elements that temporarily interrupt the workflow.
- **Focus States:** Elements do not use shadows for focus; instead, they use a 2px offset ring in the primary color (#1a56db) to provide high-contrast accessibility.

## Shapes

The shape language is consistently **Rounded**, leaning towards a modern and friendly institutional feel.

- **Standard Elements:** Buttons, inputs, and small widgets use a 0.5rem (8px) radius.
- **Large Containers:** Cards and modals utilize a 1rem (16px) radius to create a soft, inviting frame for content.
- **Interactive Feedback:** On hover, rounded elements should maintain their radius but may slightly scale (1.02x) to provide a tactile sense of responsiveness.

## Components

### Buttons
- **Primary:** Solid #1a56db background, white text. No border. On hover, darken background by 10%.
- **Secondary:** White background, #1a56db text, 1px border of #d1d5db.
- **Loading State:** Replace label with a centered spinner; button width must remain constant to avoid layout shift.

### Input Fields
- **Default:** 1px border (#d1d5db), white background.
- **Focus:** 1px border (#1a56db) with a 3px semi-transparent primary-color halo.
- **Icons:** Use 20px functional icons (Outlined) in #9ca3af, positioned 12px from the start of the field.

### Cards
- **Structure:** 1rem corner radius, Level 1 shadow, 24px internal padding.
- **Header:** Cards should include an optional header section with a subtle bottom border (#f3f4f6) to separate title metadata from the body.

### Chips/Badges
- **Style:** Small 12px font, semi-bold. Backgrounds should be 10% opacity versions of their respective colors (e.g., Success Green at 10% opacity) with 100% opacity text for contrast.

### Lists
- **Density:** Use 16px vertical padding for list items to maintain the "spacious" institutional feel.
- **Dividers:** Use 1px #f3f4f6 lines, inset by the padding of the container.