resource "aws_lb_listener" "plain_http" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/app/cs/1234567890abcdef"
  port              = 80
  protocol          = "HTTP" # expect: CS-AWS-090

  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:targetgroup/cs/1234567890abcdef"
  }
}
