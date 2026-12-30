# DELIBERATELY VULNERABLE SAMPLE — NEVER DEPLOY
# Missing ssl_policy defaults AWS ALB listener to classical-only ELBSecurityPolicy-2016-08.
resource "aws_lb_listener" "portal_https" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:eu-central-1:000000000000:loadbalancer/app/portal/example"
  port              = 443
  protocol          = "HTTPS"
  certificate_arn   = "arn:aws:acm:eu-central-1:000000000000:certificate/example-cert-id"

  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:eu-central-1:000000000000:targetgroup/portal/example"
  }
}
