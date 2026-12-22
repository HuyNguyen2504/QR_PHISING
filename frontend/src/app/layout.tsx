import type { Metadata, Viewport } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'Quishing Guard — Next.js + Node.js + DistilBERT',
  description:
    'Hệ thống phát hiện mã QR lừa đảo sử dụng DistilBERT, giải mã QR đa tầng và khôi phục đích đến HTTP (URL Expansion).',
};

export const viewport: Viewport = {
  width: 'device-width',
  initialScale: 1,
  maximumScale: 5,
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="vi">
      <body>{children}</body>
    </html>
  );
}
