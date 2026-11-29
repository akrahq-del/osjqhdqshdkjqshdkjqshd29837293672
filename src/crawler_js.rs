#![allow(dead_code, unused_imports)]

//! Crawler JS complet — oxc_parser AST, extraction endpoints, templates

use crate::normalize::join_url;
use crate::types::{Host, Provenance, WorkItem};
use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::SourceType;
use std::sync::Arc;

pub struct JsCrawler {
    max_depth: u8,
    max_pages_per_host: u64,
}

impl JsCrawler {
    pub fn new(max_depth: u8, max_pages_per_host: u64) -> Self {
        Self {
            max_depth,
            max_pages_per_host,
        }
    }

    pub fn extract_urls(&self, js_content: &str, base_url: &str, _host: &Host) -> Vec<String> {
        let mut urls = Vec::new();
        
        let allocator = Allocator::default();
        let source_type = SourceType::default().with_module(true).with_jsx(false);
        
        let parser = Parser::new(&allocator, js_content, source_type);
        let result = parser.parse();
        
        if !result.errors.is_empty() {
            return self.extract_urls_regex(js_content, base_url);
        }
        
        let program = result.program;
        
        for stmt in &program.body {
            self.visit_statement(stmt, base_url, &mut urls);
        }
        
        self.extract_templates(&mut urls, base_url);
        
        urls.sort();
        urls.dedup();
        urls.into_iter().take(self.max_pages_per_host as usize).collect()
    }
    
    fn visit_statement(&self, stmt: &oxc_ast::ast::Statement, base_url: &str, urls: &mut Vec<String>) {
        use oxc_ast::ast::*;
        
        match stmt {
            Statement::ExpressionStatement(expr_stmt) => {
                self.visit_expression(&expr_stmt.expression, base_url, urls);
            }
            Statement::VariableDeclaration(var_decl) => {
                for decl in &var_decl.declarations {
                    if let Some(init) = &decl.init {
                        self.visit_expression(init, base_url, urls);
                    }
                }
            }
            _ => {}
        }
    }
    
    fn visit_expression(&self, expr: &oxc_ast::ast::Expression, base_url: &str, urls: &mut Vec<String>) {
        use oxc_ast::ast::*;
        
        match expr {
            Expression::StringLiteral(lit) => {
                let value = lit.value.as_str();
                if self.is_potential_url(value) {
                    if let Ok(full) = join_url(base_url, value) {
                        urls.push(full);
                    }
                }
            }
            Expression::TemplateLiteral(tmpl) => {
                for quasi in &tmpl.quasis {
                    let value = quasi.value.raw.as_str();
                    if self.is_potential_url(value) {
                        if let Ok(full) = join_url(base_url, value) {
                            urls.push(full);
                        }
                    }
                }
            }
            Expression::CallExpression(call) => {
                for arg in &call.arguments {
                    if let oxc_ast::ast::Argument::StringLiteral(lit) = arg {
                        let value = lit.value.as_str();
                        if self.is_potential_url(value) {
                            if let Ok(full) = join_url(base_url, value) {
                                urls.push(full);
                            }
                        }
                    }
                }
            }
            Expression::ObjectExpression(obj) => {
                for prop in &obj.properties {
                    if let oxc_ast::ast::ObjectPropertyKind::ObjectProperty(p) = prop {
                        self.visit_expression(&p.value, base_url, urls);
                    }
                }
            }
            Expression::ArrayExpression(arr) => {
                for elem in &arr.elements {
                    if let oxc_ast::ast::ArrayExpressionElement::StringLiteral(lit) = elem {
                        let value = lit.value.as_str();
                        if self.is_potential_url(value) {
                            if let Ok(full) = join_url(base_url, value) {
                                urls.push(full);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    
    fn is_potential_url(&self, s: &str) -> bool {
        if s.len() < 3 || s.len() > 300 {
            return false;
        }
        
        if s.starts_with("data:") || s.starts_with("blob:") {
            return false;
        }
        
        let lower = s.to_lowercase();
        if lower.ends_with(".png") || lower.ends_with(".jpg") || lower.ends_with(".gif") 
            || lower.ends_with(".woff") || lower.ends_with(".woff2") || lower.ends_with(".ttf")
            || lower.ends_with(".svg") || lower.ends_with(".css") {
            return false;
        }
        
        s.contains('/') || s.starts_with("http") || s.contains("api") || s.contains("v1") || s.contains("graphql")
    }
    
    fn extract_templates(&self, urls: &mut Vec<String>, base_url: &str) {
        let templates = urls.clone();
        for template in templates {
            if template.contains("${") || template.contains('{') {
                let variants = vec!["1", "v1", "admin", "me", "users", "config"];
                for variant in variants {
                    let expanded = template.replace("${", variant).replace('{', variant).replace('}', "");
                    if let Ok(full) = join_url(base_url, &expanded) {
                        urls.push(full);
                    }
                }
            }
        }
    }

    fn extract_urls_regex(&self, js_content: &str, base_url: &str) -> Vec<String> {
        let mut urls = Vec::new();
        
        if let Ok(re) = regex::Regex::new(r#"["'`](/[a-zA-Z0-9/_.-]+)["'`]"#) {
            for cap in re.captures_iter(js_content) {
                if let Some(path) = cap.get(1) {
                    if let Ok(full) = join_url(base_url, path.as_str()) {
                        urls.push(full);
                    }
                }
            }
        }
        
        if let Ok(re) = regex::Regex::new(r#"(https?://[^\s"'`<>]+)"#) {
            for cap in re.captures_iter(js_content) {
                if let Some(url) = cap.get(1) {
                    urls.push(url.as_str().to_string());
                }
            }
        }
        
        urls.sort();
        urls.dedup();
        urls
    }

    pub fn generate_items(&self, urls: Vec<String>, host: Host, depth: u8) -> Vec<WorkItem> {
        let mut items = Vec::new();
        let mut id = 1u64;
        
        for url in urls.into_iter().take(self.max_pages_per_host as usize) {
            items.push(WorkItem {
                url_id: crate::types::UrlId(id),
                url,
                host: host.clone(),
                depth,
                provenance: Provenance::Crawl,
                priority: 75,
                deadline_ms: None,
            });
            id += 1;
        }
        
        items
    }
}

impl Default for JsCrawler {
    fn default() -> Self {
        Self::new(3, 500)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_urls_ast() {
        let crawler = JsCrawler::default();
        let js = r#"
            const API_URL = "/api/v1/users";
            fetch("https://example.com/data");
            const path = '/admin/config';
            const routes = ["/home", "/about"];
        "#;
        
        let urls = crawler.extract_urls(js, "http://example.com", &Host::new("example.com"));
        assert!(!urls.is_empty());
        assert!(urls.iter().any(|u| u.contains("/api/v1/users")));
    }
    
    #[test]
    fn test_filter_static_assets() {
        let crawler = JsCrawler::default();
        assert!(!crawler.is_potential_url("/image.png"));
        assert!(crawler.is_potential_url("/api/data"));
    }
}
