import type { Metadata } from "next";
import "./styles.css";
export const metadata: Metadata = {
  title: "SlopGuard · Dependency admission",
  description: "Never install a hallucination.",
};
export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
