# Single-node file-backed OpenBao configuration for the local compose stack.
# TLS is terminated at Caddy / the internal control network; unseal material is
# generated on first boot and stored only in the openbao_data volume.
ui = true

storage "raft" {
  path    = "/openbao/file/data"
  node_id = "sekira-openbao-1"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}

api_addr     = "http://openbao:8200"
cluster_addr = "http://openbao:8201"
