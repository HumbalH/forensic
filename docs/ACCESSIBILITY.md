# Accessibility

Week 4 of the proposal's plan covers accessibility. The target is WCAG 2.2 level AA for the web interface. This page lists what was done, how it is checked, and what is still open.

## What the interface does

| Area | What was done | WCAG |
| --- | --- | --- |
| Keyboard | Every control is a native `button`, `a`, `input` or `select`, so all of it works with Tab, Enter and Space. A **Skip to main content** link is the first thing in the Tab order on every page | 2.1.1, 2.4.1 |
| Focus | One visible focus ring for everything (`:focus-visible`, 2 px, dark green in light mode, light green in dark mode, offset so it doesn't hide the control's own border) | 2.4.7, 2.4.11 |
| Tabs | The dashboard sections and the custody/notes switcher follow the WAI-ARIA tabs pattern (`components/tabs.tsx`): `role="tablist"`/`tab`/`tabpanel`, only the active tab in the Tab order, arrow keys, Home and End move between tabs | 4.1.2 |
| Status messages | The evidence count, verify results and loading messages are `role="status"` or `aria-live="polite"`, so screen readers announce them without moving focus. Errors are `role="alert"` | 4.1.3 |
| Labels | Every input has a label, visible or `sr-only` (search, status and severity filters, new case fields, upload, custody and note forms). The history checkboxes say which run they pick | 1.3.1, 3.3.2 |
| Tables | Header cells have `scope`; the history and comparison tables have captions; comparison rows use row headers | 1.3.1 |
| Not colour alone | Severity badges carry a symbol and a word as well as a colour (✕ Critical, !! High, ! Medium, i Low, ✓ No issues, ○ Not verified). Status pills and the selected evidence item have text or a border, not just a tint; the selected item is marked `aria-current` | 1.4.1 |
| Contrast | Secondary text moved from `zinc-500` to `zinc-600` and error text from `red-600` to `red-700` on light backgrounds, so small text stays above 4.5:1 | 1.4.3 |
| Hidden context | Screen readers hear "Severity:", "Status:" and "Signed in as" before the visible value, and report links say they open in a new tab | 2.4.4, 3.2.5 |
| Motion | `prefers-reduced-motion` turns off transitions and animations | 2.3.3 |
| Structure | One `h1` per page, headings in order, landmark `main` with `id="main"` as the skip-link target | 1.3.1, 2.4.6 |

## How it is checked

- **Lint.** `eslint-plugin-jsx-a11y`'s recommended rules run as errors in `npm run lint`, so a missing label, a click handler on a `div` or an invalid ARIA attribute fails the lint step. Turning it on found the new-case inputs had labels that weren't linked to them, which was fixed.
- **Keyboard check.** In a browser, using the keyboard only: the skip link is the first Tab stop and moves focus to the main content, and the dashboard tabs move with the arrow keys, with the focus ring visible.

## Known gaps

- No full audit with an automated scanner such as axe, no test with a real screen reader, and no test with users who rely on assistive technology. The live regions and labels are in place but their announcements haven't been heard end to end.
- The PDF report is not tagged, so screen readers read it as plain text without structure.
- Colour contrast was checked for the light theme's text classes; the dark theme uses the Tailwind defaults.
