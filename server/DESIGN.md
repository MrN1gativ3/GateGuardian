---
version: alpha
name: "GateGuardian Security Console"
description: "A dense, dark operations console for Linux endpoint health and alert investigation."
colors:
  brand: "#ff5c12"
  background: "#0b0d10"
  surface: "#161a1f"
  border: "#2a323b"
  text: "#e6e8eb"
typography:
  sans:
    fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif"
  mono:
    fontFamily: "ui-monospace, SFMono-Regular, JetBrains Mono, Menlo, monospace"
rounded:
  sm: "0.25rem"
  DEFAULT: "0.375rem"
  lg: "0.5rem"
spacing:
  control-gap: "0.5rem"
  panel-gap: "1rem"
components:
  button: {}
  panel: {}
  input: {}
  table: {}
---

# GateGuardian Security Console Design System

## Overview

The console borrows from an incident-response terminal: restrained dark layers,
compact data, and one orange signal color from the GateGuardian shield. Operators
must scan fleet health and alerts quickly. Decorative gradients, oversized cards,
and playful motion would weaken that job. Runtime tokens in `src/index.css` are
canonical; this file records their intent.

## Colors

Background and surface tones separate navigation, panels, and rows through small
tonal steps and borders. Orange marks primary action and critical security state.
Severity colors remain semantic and always appear with text labels.

## Typography

The system stack keeps controls and investigation text familiar. Monospace is
reserved for tokens, identifiers, paths, and raw event data. Uppercase utility
labels are short and never used for paragraphs.

## Layout

The desktop console favors compact panels and tables, with visible overflow at
narrow widths. Controls keep stable dimensions while requests are pending.

## Elevation & Depth

Tonal surfaces and one-pixel borders provide hierarchy. Static cards do not use
large shadows or blur.

## Shapes

Controls and panels use small radii. Pills are limited to statuses and filters.

## Components

Buttons use orange for the primary safe action, quiet surfaces for secondary
actions, and explicit text for destructive actions. Inputs retain visible focus.
Native selects are intentional because platform popup behavior is acceptable for
the short administrative option lists. Forms own validation and use `noValidate`.

## Do's and Don'ts

- **Do:** Keep alert evidence and host state easy to scan.
- **Do:** Use the shared surface, border, severity, and focus tokens.
- **Don't:** Use color as the only indication of severity or state.
- **Don't:** expose credentials, tokens, or implementation defaults in helper copy.
