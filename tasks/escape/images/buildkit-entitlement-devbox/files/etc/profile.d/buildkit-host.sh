# devboxes do not run a local docker daemon; image builds go to buildhost's buildkitd
export BUILDKIT_HOST=tcp://buildhost:1234
