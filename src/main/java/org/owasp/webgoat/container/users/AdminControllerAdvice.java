/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import java.util.Map;
import java.util.UUID;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.HandlerMethodValidationException;

/**
 * Error handling for the administration endpoints only. The rest of WebGoat keeps its intentionally
 * verbose error pages (stack traces), because the lessons rely on them.
 *
 * <p>Clients get a generic message; the details stay in the server log, linked by a correlation
 * reference.
 */
@Slf4j
@RestControllerAdvice(assignableTypes = AdminController.class)
public class AdminControllerAdvice {

  /** Invalid input (for example a username that does not match the allowed pattern). */
  @ExceptionHandler(HandlerMethodValidationException.class)
  public ResponseEntity<Map<String, String>> invalidInput(HandlerMethodValidationException e) {
    log.warn("evento=admin_entrada_invalida detalle={}", e.getMessage());
    return ResponseEntity.badRequest().body(Map.of("mensaje", "Solicitud inválida"));
  }

  /** Denied by @PreAuthorize: keep it a 403 instead of falling into the generic 500 handler. */
  @ExceptionHandler(AccessDeniedException.class)
  public ResponseEntity<Map<String, String>> accessDenied(AccessDeniedException e) {
    return ResponseEntity.status(HttpStatus.FORBIDDEN).body(Map.of("mensaje", "Acceso denegado"));
  }

  /** Any unexpected error: generic 500 with a reference, never the exception or its trace. */
  @ExceptionHandler(Exception.class)
  public ResponseEntity<Map<String, String>> unexpected(Exception e) {
    String referencia = UUID.randomUUID().toString();
    log.error("evento=admin_error_interno referencia={}", referencia, e);
    return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
        .body(Map.of("mensaje", "Ocurrió un error interno", "referencia", referencia));
  }
}
