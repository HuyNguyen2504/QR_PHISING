import type { NextConfig } from 'next';

const BACKEND_INTERNAL_URL = (
  process.env.BACKEND_INTERNAL_URL || 'http://127.0.0.1:4000'
).replace(/\/+$/, '');

const nextConfig: NextConfig = {
  async rewrites() {
    return [
      {
        source: '/api/:path*',
        destination: `${BACKEND_INTERNAL_URL}/api/:path*`,
      },
      {
        source: '/collected-images/:path*',
        destination: `${BACKEND_INTERNAL_URL}/collected-images/:path*`,
      },
    ];
  },
};

export default nextConfig;
