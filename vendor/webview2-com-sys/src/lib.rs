pub mod embedded_loader;

#[allow(
    non_snake_case,
    non_upper_case_globals,
    non_camel_case_types,
    dead_code,
    clippy::all
)]
pub mod Microsoft {
    pub mod Web {
        pub mod WebView2 {
            pub mod Win32 {
                mod windows_core {
                    macro_rules! link_webview2 {
                        ($library:literal $abi:literal fn CompareBrowserVersions($v1:ident : $t1:ty, $v2:ident : $t2:ty, $res:ident : $t3:ty) -> $ret:ty) => {
                            #[inline]
                            unsafe fn CompareBrowserVersions($v1: $t1, $v2: $t2, $res: $t3) -> $ret {
                                crate::embedded_loader::compare_browser_versions($v1, $v2, $res)
                            }
                        };
                        ($library:literal $abi:literal fn CreateCoreWebView2Environment($h:ident : $t1:ty) -> $ret:ty) => {
                            #[inline]
                            unsafe fn CreateCoreWebView2Environment($h: $t1) -> $ret {
                                crate::embedded_loader::create_environment($h)
                            }
                        };
                        ($library:literal $abi:literal fn CreateCoreWebView2EnvironmentWithOptions($b:ident : $t1:ty, $u:ident : $t2:ty, $o:ident : $t3:ty, $h:ident : $t4:ty) -> $ret:ty) => {
                            #[inline]
                            unsafe fn CreateCoreWebView2EnvironmentWithOptions($b: $t1, $u: $t2, $o: $t3, $h: $t4) -> $ret {
                                crate::embedded_loader::create_environment_with_options($b, $u, $o, $h)
                            }
                        };
                        ($library:literal $abi:literal fn GetAvailableCoreWebView2BrowserVersionString($b:ident : $t1:ty, $v:ident : $t2:ty) -> $ret:ty) => {
                            #[inline]
                            unsafe fn GetAvailableCoreWebView2BrowserVersionString($b: $t1, $v: $t2) -> $ret {
                                crate::embedded_loader::get_browser_version_string($b, $v)
                            }
                        };
                        ($library:literal $abi:literal fn GetAvailableCoreWebView2BrowserVersionStringWithOptions($b:ident : $t1:ty, $o:ident : $t2:ty, $v:ident : $t3:ty) -> $ret:ty) => {
                            #[inline]
                            unsafe fn GetAvailableCoreWebView2BrowserVersionStringWithOptions($b: $t1, $o: $t2, $v: $t3) -> $ret {
                                crate::embedded_loader::get_browser_version_string_with_options($b, $o, $v)
                            }
                        };
                    }

                    pub(crate) use ::windows_core::*;
                    pub(crate) use link_webview2 as link;
                }

                include!("bindings.rs");
            }
        }
    }
}

pub mod declared_interfaces;

#[cfg(test)]
mod test {
    use windows_core::w;

    use crate::Microsoft::Web::WebView2::Win32::*;

    #[test]
    fn compare_eq() {
        let mut result = 1;
        unsafe { CompareBrowserVersions(w!("1.0.0"), w!("1.0.0"), &mut result) }.unwrap();
        assert_eq!(0, result);
    }

    #[test]
    fn compare_lt() {
        let mut result = 0;
        unsafe { CompareBrowserVersions(w!("1.0.0"), w!("1.0.1"), &mut result) }.unwrap();
        assert_eq!(-1, result);
    }

    #[test]
    fn compare_gt() {
        let mut result = 0;
        unsafe { CompareBrowserVersions(w!("2.0.0"), w!("1.0.1"), &mut result) }.unwrap();
        assert_eq!(1, result);
    }
}
