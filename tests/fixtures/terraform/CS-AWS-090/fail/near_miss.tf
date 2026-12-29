# A redirect, but to another HTTP port; and a listener that relies on the HTTP default.
resource "aws_lb_listener" "redirect_to_http" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/cs/1234567890abcdef"
  port              = 80
  protocol          = "HTTP" # expect: CS-AWS-090

  default_action {
    type = "redirect"

    redirect {
      port        = "8080"
      protocol    = "HTTP"
      status_code = "HTTP_302"
    }
  }
}

resource "aws_alb_listener" "default_protocol" { # expect: CS-AWS-090
  load_balancer_arn = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/cs/1234567890abcdef"
  port              = 8080

  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:targetgroup/cs/1234567890abcdef"
  }
}
