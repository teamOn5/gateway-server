package com.teamon5.gateway.security;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

@Component
@ConfigurationProperties(prefix = "gateway.auth")
public class GatewayAuthProperties {

    private String jwtSecret;
    private String revocation = "redis";
    private String internalTokenSecret;

    public String getJwtSecret() {
        return jwtSecret;
    }

    public void setJwtSecret(String jwtSecret) {
        this.jwtSecret = jwtSecret;
    }

    public String getRevocation() {
        return revocation;
    }

    public void setRevocation(String revocation) {
        this.revocation = revocation;
    }

    public String getInternalTokenSecret() {
        return internalTokenSecret;
    }

    public void setInternalTokenSecret(String internalTokenSecret) {
        this.internalTokenSecret = internalTokenSecret;
    }
}
