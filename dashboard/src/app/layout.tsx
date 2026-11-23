import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Endpoint Security Audit & Hardening Dashboard",
  description:
    "Interactive endpoint security posture, risk classification, and remediation dashboard."
};

export default function RootLayout({
  children
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
