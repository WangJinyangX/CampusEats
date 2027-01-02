// Candidate-only DAG. Normal Compose builds retain the original Dockerfiles.
// Build each source once. The final target consumes THIS result as a named context,
// not a later rebuild. Keep the same result available as a scan archive.
group "campus_verified" {
  targets = ["input_server", "verified_server", "input_web", "verified_web", "input_mysql", "verified_mysql", "input_redis", "verified_redis"]
}

variable "CAMPUS_SOURCE_SHA" {}
variable "CAMPUS_RUNTIME_REFRESH" {}

target "input_server" {
  inherits = ["server"]
  target = "build"
  platforms = ["linux/amd64"]
  tags = ["campuseats-stage-server:candidate"]
  output = ["type=docker,dest=.local/build-inputs/server.tar"]
}

target "verified_server" {
  inherits = ["server"]
  // Never inherit a tag or an image ID from a developer's daily .env.
  tags = ["campuseats-server:v1"]
  platforms = ["linux/amd64"]
  contexts = { "build" = "target:input_server" }
  args = {
    SOURCE_REVISION = CAMPUS_SOURCE_SHA
    RUNTIME_REFRESH = CAMPUS_RUNTIME_REFRESH
  }
  output = ["type=docker"]
}

target "input_web" {
  inherits = ["web"]
  target = "build"
  platforms = ["linux/amd64"]
  tags = ["campuseats-stage-web:candidate"]
  output = ["type=docker,dest=.local/build-inputs/web.tar"]
}

target "verified_web" {
  inherits = ["web"]
  // Never inherit a tag or an image ID from a developer's daily .env.
  tags = ["campuseats-web:v1"]
  platforms = ["linux/amd64"]
  contexts = { "build" = "target:input_web" }
  args = {
    SOURCE_REVISION = CAMPUS_SOURCE_SHA
    RUNTIME_REFRESH = CAMPUS_RUNTIME_REFRESH
  }
  output = ["type=docker"]
}

target "input_mysql" {
  inherits = ["mysql"]
  target = "runtime-rpms"
  platforms = ["linux/amd64"]
  tags = ["campuseats-stage-mysql:candidate"]
  output = ["type=docker,dest=.local/build-inputs/mysql.tar"]
}

target "verified_mysql" {
  inherits = ["mysql"]
  // Never inherit a tag or an image ID from a developer's daily .env.
  tags = ["campuseats-mysql:v1"]
  platforms = ["linux/amd64"]
  contexts = { "runtime-rpms" = "target:input_mysql" }
  args = {
    SOURCE_REVISION = CAMPUS_SOURCE_SHA
    RUNTIME_REFRESH = CAMPUS_RUNTIME_REFRESH
  }
  output = ["type=docker"]
}

target "input_redis" {
  inherits = ["redis"]
  target = "upstream"
  platforms = ["linux/amd64"]
  tags = ["campuseats-stage-redis:candidate"]
  output = ["type=docker,dest=.local/build-inputs/redis.tar"]
}

target "verified_redis" {
  inherits = ["redis"]
  // Never inherit a tag or an image ID from a developer's daily .env.
  tags = ["campuseats-redis:v1"]
  platforms = ["linux/amd64"]
  contexts = { "upstream" = "target:input_redis" }
  args = {
    SOURCE_REVISION = CAMPUS_SOURCE_SHA
    RUNTIME_REFRESH = CAMPUS_RUNTIME_REFRESH
  }
  output = ["type=docker"]
}
