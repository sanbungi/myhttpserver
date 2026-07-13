global {
  worker_processes       = 1
  max_connections        = 1024
  max_connections_per_ip = 40
  max_body_size          = 67108864

  logging {
    level  = "info"
    output = "stdout"
  }
}

server "dokuwiki" {
  host = "0.0.0.0"
  port = 80
  root = "/opt/dokuwiki-dist"

  route "/" {
    type = "proxy"

    backend {
      upstream   = "http://127.0.0.1:8080"
      ssrf_allow = ["127.0.0.1/32"]

      headers {
        set = {
          Host             = "$host"
          X-Forwarded-Host = "$host"
          X-Forwarded-For  = "$remote_addr"
        }
      }
    }
  }
}
