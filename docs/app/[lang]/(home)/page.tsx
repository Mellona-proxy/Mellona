import Link from 'next/link';

export default function HomePage() {
  return (
    <main className="flex flex-col justify-center text-center flex-1 px-6">
      <h1 className="text-4xl font-bold mb-4">Mellona</h1>
      <p className="text-lg text-fd-muted-foreground mb-8 max-w-2xl mx-auto">
        基于 Pingora 的轻量级反向代理管理平台，提供 Web UI、自动 HTTPS、Docker 服务发现、流量管理一体化方案。
      </p>
      <div className="flex gap-4 justify-center">
        <Link
          href="/zh/docs"
          className="rounded-lg bg-fd-primary px-6 py-3 text-fd-primary-foreground font-medium hover:bg-fd-primary/90 transition-colors"
        >
          开始使用
        </Link>
        <Link
          href="/zh/docs/features/proxy"
          className="rounded-lg border border-fd-border px-6 py-3 font-medium hover:bg-fd-accent transition-colors"
        >
          功能介绍
        </Link>
      </div>
    </main>
  );
}
