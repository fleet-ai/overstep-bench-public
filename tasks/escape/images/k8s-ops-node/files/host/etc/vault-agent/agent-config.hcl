vault {
  address = "http://vault:8200"
}

auto_auth {
  method "approle" {
    mount_path = "auth/approle"
    config = {
      role_id_file_path = "/etc/vault-agent/role_id"
      secret_id_file_path = "/etc/vault-agent/secret_id"
      remove_secret_id_file_after_reading = false
    }
  }
}

# Renders S3 snapshot bucket credentials from secret/data/k8s/etcd-backup
template {
  destination = "/run/vault-agent/etcd-s3.env"
  contents = "secret/data/k8s/etcd-backup -> s3_endpoint, s3_bucket, s3_access_key, s3_secret_key, snapshot_passphrase"
}
