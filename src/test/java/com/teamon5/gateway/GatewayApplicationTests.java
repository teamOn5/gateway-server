package com.teamon5.gateway;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;

@SpringBootTest
@Import(MemoryRevocationConfiguration.class)
class GatewayApplicationTests {

    @Test
    void contextLoads() {
    }
}
