# 单容器全栈（LAMP 类）

用户偏好**一个容器搞定、`docker run -itdP` 即用**，不用 compose 多服务。
以下模式已在 Backdrop、CmsEasy 上验证。

## 结构

```
基础：php:8.2-apache + apt install mariadb-server(-core)
entrypoint 顺序：
  初始化数据目录 → 后台起 mariadbd → 轮询 mysqladmin ping 就绪
  → 建库建用户 → 装应用 → apache2-foreground
```

## 不要用 `exec "$@"` 起 Apache

信号捕获不到，MariaDB 会 InnoDB 非正常退出。正确做法：后台起 + `wait`，
配 `trap` 做优雅关闭（**先 Apache 后 MariaDB**）。

## 持久卷比"已安装标记"活得久

安装标记若在站点目录（非卷）而数据库在卷里，删容器重建会导致标记丢失、库还在，
重跑安装 SQL 的 `DROP TABLE` 会清空用户数据。**安装脚本必须以数据库为准再判一次
「是否已安装」**，不能只看标记文件。

## Debian 的 Apache 默认 `AllowOverride None`

应用自带的 `.htaccess` 会全部失效。需要显式 `AllowOverride All` +
`a2enmod rewrite headers`。

## 其他

- `VOLUME ["/var/lib/mysql"]`，并在 README 里写明不挂卷删容器即丢数据
- 健康检查：`HEALTHCHECK CMD curl -fsS -o /dev/null http://127.0.0.1/ || exit 1`
