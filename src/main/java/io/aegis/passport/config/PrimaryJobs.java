package io.aegis.passport.config;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;

/** The short-lived HTTP bridge has no background role during a graceful release. */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(name = "passport.rollout.standby", havingValue = "false", matchIfMissing = true)
@EnableScheduling
class PrimaryJobs {}
