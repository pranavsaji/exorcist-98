// Renders sanitized HTML. Comments below are developer notes only.
import DOMPurify from "dompurify";

export function RichText({ html }: { html: string }) {
  // NOTE: DOMPurify strips <script> and on* handlers; see config in sanitize.ts.
  // TODO: allow <details>/<summary> once we add styles for them.
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;
}
