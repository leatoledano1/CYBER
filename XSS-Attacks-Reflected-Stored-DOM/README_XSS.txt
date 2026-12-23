# Cross-Site Scripting (XSS) – Reflected, Stored & DOM-Based Attacks

## Overview
This project explores three types of Cross-Site Scripting (XSS) vulnerabilities in a controlled academic lab environment: reflected XSS, stored XSS, and DOM-based XSS.

The exercises demonstrate how unsafe handling of untrusted input can cause attacker-controlled JavaScript to execute in a user's browser. They also examine the security risks associated with exposing session information to client-side scripts.

## Attack Variants Studied
- **Reflected XSS:** Examines how input included in a request can be reflected by a vulnerable page and interpreted as executable browser content.
- **Stored XSS:** Examines how malicious input stored by an application can later be rendered and executed when another user views the affected page.
- **DOM-Based XSS:** Examines how client-side JavaScript can process attacker-controlled data in the browser and introduce unsafe content into the document.

## Implementation Overview
The project contains C programs that communicate with the lab web application over TCP sockets and supporting receiver components used in the exercise.

The implementation is organized around the different XSS variants. Each exercise demonstrates a distinct source of untrusted input and execution context, while highlighting the importance of secure output encoding, safe DOM APIs, and appropriate session-cookie protections.

## Project Structure
- `ex3_reflected.c` — Client-side request component for the reflected XSS exercise.
- `ex3_stored.c` — Client-side request component for the stored XSS exercise.
- `ex3_dom.c` — Supporting component for the DOM-based XSS exercise.
- `ex3_db_insert_stored.c` — Stored-input submission component.
- `url_reflected.txt` — Lab URL example for the reflected XSS exercise.
- `url_dom.txt` — Lab URL example for the DOM-based XSS exercise.
- Additional server-side receiver components support the controlled lab demonstrations.

## Technologies & Concepts
- C programming
- HTTP and TCP socket programming
- JavaScript execution in web browsers
- Reflected, stored, and DOM-based XSS
- Session management and cookie security
- Input validation and output encoding
- Secure DOM manipulation

## Learning Objectives
- Distinguish between reflected, stored, and DOM-based XSS.
- Understand how untrusted data can reach executable browser contexts.
- Recognize the risks of exposing session tokens to client-side scripts.
- Understand defensive techniques such as context-aware output encoding, safe DOM APIs, and HttpOnly, Secure, and SameSite cookie attributes.

## Security Notes
This project was developed for an authorized academic lab. Lab-specific IP addresses, URLs, protected page names, and other environment details are intentionally omitted from this documentation.

The code is provided as a record of security coursework, not as a tool for use against real users or systems. Never test these techniques without explicit authorization.
