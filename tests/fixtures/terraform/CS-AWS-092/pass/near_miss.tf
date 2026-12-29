# Viewers must use HTTPS; the plain HTTP hop is between CloudFront and the origin, which is
# a different setting (origin_protocol_policy).
resource "aws_cloudfront_distribution" "http_origin" {
  enabled = true

  origin {
    domain_name = "origin.example.com"
    origin_id   = "custom"

    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "http-only"
      origin_ssl_protocols   = ["TLSv1.2"]
    }
  }

  default_cache_behavior {
    target_origin_id       = "custom"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
    viewer_protocol_policy = "https-only"
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    cloudfront_default_certificate = true
  }
}
